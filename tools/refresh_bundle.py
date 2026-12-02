#!/usr/bin/env python3
"""refresh_bundle.py — automated token extraction from NSP into a relayd bundle.

Run as root (frida must attach to networkserviceproxy):
    sudo tools/fridaenv/bin/python tools/refresh_bundle.py [--out tokens/bundle.json]

Steps:
  1. pgrep networkserviceproxy (must be running; trigger with a WiFi bounce)
  2. frida-attach, SecItemCopyMatching inside NSP -> decrypted ProxyToken stores
  3. parse each store (NSKeyedArchiver bplist), collect token blobs
     (321B RSABSSA: 0x01||keyID||msg||sig ; 354B Apple PAT: 0x00 0x02||keyID||msg||sig64)
  4. write bundle v1 atomically
"""
import argparse, base64, json, os, plistlib, subprocess, sys, time

JS = r'''
function G(n){return Module.getGlobalExportByName(n)}
const CFSTR = (s) => new NativeFunction(G('CFStringCreateWithCString'),'pointer',['pointer','pointer','int'])(NULL, Memory.allocUtf8String(s), 0x08000100);
const kSecClass = CFSTR('class');
const kSecClassGenericPassword = CFSTR('genp');
const kSecAttrService = CFSTR('svce');
const kSecAttrAccount = CFSTR('acct');
const kSecReturnData = CFSTR('r_Data');
const kSecReturnAttributes = CFSTR('r_Attributes');
const kSecMatchLimit = CFSTR('m_Limit');
const kCFBooleanTrue = Module.getGlobalExportByName('kCFBooleanTrue').readPointer();
const dict = (pairs) => {
    const d = new NativeFunction(G('CFDictionaryCreateMutable'),'pointer',['pointer','long','pointer','pointer'])(NULL, pairs.length, G('kCFTypeDictionaryKeyCallBacks'), G('kCFTypeDictionaryValueCallBacks'));
    const add = new NativeFunction(G('CFDictionaryAddValue'),'void',['pointer','pointer','pointer']);
    for (const [k,v] of pairs) add(d,k,v);
    return d;
};
const q = dict([[kSecClass,kSecClassGenericPassword],[kSecAttrService,CFSTR('com.apple.NetworkServiceProxy.ProxyToken')],
                [kSecReturnData,kCFBooleanTrue],[kSecReturnAttributes,kCFBooleanTrue],[kSecMatchLimit,CFSTR('m_LimitAll')]]);
const out = Memory.alloc(8); out.writePointer(NULL);
const rc = new NativeFunction(G('SecItemCopyMatching'),'int',['pointer','pointer'])(q, out);
if (rc !== 0) { console.log('SecItemCopyMatching rc=' + rc); } else {
  const arr = out.readPointer();
  const n = new NativeFunction(G('CFArrayGetCount'),'long',['pointer'])(arr);
  const getVal = new NativeFunction(G('CFArrayGetValueAtIndex'),'pointer',['pointer','long']);
  const dictGet = new NativeFunction(G('CFDictionaryGetValue'),'pointer',['pointer','pointer']);
  for (let i=0;i<n;i++) {
    const d = getVal(arr, i);
    const acct = dictGet(d, kSecAttrAccount);
    const data = dictGet(d, CFSTR('v_Data'));
    if (!data) continue;
    const dlen = new NativeFunction(G('CFDataGetLength'),'long',['pointer'])(data);
    const dptr = new NativeFunction(G('CFDataGetBytePtr'),'pointer',['pointer'])(data);
    let accs = '?';
    try { const b = Memory.alloc(256); new NativeFunction(G('CFStringGetCString'),'int',['pointer','pointer','long','int'])(acct, b, 256, 0x08000100); accs = b.readUtf8String(); } catch(e){}
    const hex = Array.from(new Uint8Array(dptr.readByteArray(dlen))).map(x=>('0'+x.toString(16)).slice(-2)).join('');
    send({ ev:'store', acct: accs, len: dlen, hex: hex });
  }
}
'''


def extract_from_log(since):
    """Read the STORE dumps the dylib writes to the unified log right after
    each activation (no frida needed). Returns [(acct, store_bytes)]."""
    import re
    r = subprocess.run(['log', 'show', '--start', since,
                        '--predicate', 'process == "networkserviceproxy"',
                        '--style', 'ndjson'], capture_output=True, text=True)
    streams = {}; stores = []
    for l in r.stdout.splitlines():
        if '[pb-cap] STORE|' not in l: continue
        try: d = json.loads(l)
        except Exception: continue
        em = d.get('eventMessage', '')
        m = re.match(r'\[pb-cap\] STORE\|([^|]+)\|(\d+)\|c(\d+)/(\d+) ?(.*)$', em)
        if not m: continue
        acct, total, c, t, hx = m.group(1), int(m.group(2)), int(m.group(3)), int(m.group(4)), m.group(5).strip()
        if '<' in hx: streams[acct] = ['', 0]; continue
        cur, got = streams.get(acct, ['', 0])
        if c == 1: cur = ''; got = 0
        cur += hx; got = c; streams[acct] = [cur, got]
        if got == t and cur:
            raw = bytes.fromhex(cur)
            if len(raw) == total: stores.append((acct, raw))
            streams[acct] = ['', 0]
    uniq = {}
    for acct, raw in stores:
        uniq.setdefault(acct, raw)
    return list(uniq.items())


def nsp_pid():
    r = subprocess.run(['pgrep','-x','networkserviceproxy'], capture_output=True, text=True).stdout.split()
    return int(r[0]) if r else None

def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('--out', default='tokens/bundle.json')
    args = ap.parse_args()
    since = time.strftime('%Y-%m-%d %H:%M:%S', time.localtime(time.time() - 86400))
    stores = extract_from_log(since)
    if stores:
        print(f'log path: {len(stores)} stores (no frida needed)')
    else:
        pid = nsp_pid()
        if not pid:
            sys.exit('no STORE dump in log and NSP not running — purge + bounce to re-mint first')
        print(f'falling back to frida attach on pid {pid}')
        try:
            import frida
        except ImportError:
            sys.exit('frida fallback requires tools/fridaenv/bin/python')
        res = []
        s = frida.attach(pid)
        sc = s.create_script(JS)
        sc.on('message', lambda m, d: res.append(m))
        sc.load(); time.sleep(4)
        stores = [(m['payload']['acct'], bytes.fromhex(m['payload']['hex']))
                  for m in res if isinstance(m.get('payload'), dict) and m['payload'].get('ev') == 'store']
        if not stores:
            sys.exit('no ProxyToken stores returned (empty pool? purge + bounce to re-mint first)')

    out_stores = []
    for acct, raw in stores:
        inner = raw if raw[:8] == b'bplist00' else raw[raw.find(b'bplist00'):]
        try:
            d = plistlib.loads(inner)
        except Exception as e:
            print(f"  {acct}: store parse failed: {e}", file=sys.stderr); continue
        blobs = []
        def walk(o):
            if isinstance(o, bytes) and len(o) in (321, 354, 162): blobs.append(o)
            elif isinstance(o, dict):
                for v in o.values(): walk(v)
            elif isinstance(o, list):
                for v in o: walk(v)
        walk(d)
        uniq = list(dict.fromkeys(blobs))
        if uniq:
            out_stores.append({'svce': 'com.apple.mobileactivationd', 'acct': acct, 'label': acct,
                               'tokens': [{'blobs': [base64.urlsafe_b64encode(b).decode().rstrip('=') for b in uniq],
                                           'exp_apple_epoch': int(time.time() + 86400 - 978307200)}]})
        print(f"  {acct}: {len(uniq)} blobs ({sorted(set(len(b) for b in uniq))})")
    if not out_stores:
        sys.exit('no token blobs found')
    bundle = {'version': 1, 'exported': time.strftime('%Y-%m-%dT%H:%M:%SZ', time.gmtime()),
              'stores': sorted(out_stores, key=lambda s: s['acct'])}
    tmp = args.out + '.tmp'
    with open(tmp, 'w') as f: json.dump(bundle, f, indent=1)
    os.replace(tmp, args.out)
    print(f"wrote {args.out}: {sum(len(s['tokens'][0]['blobs']) for s in out_stores)} blobs across {len(out_stores)} stores")

if __name__ == '__main__':
    main()
