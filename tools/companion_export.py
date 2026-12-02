#!/usr/bin/env python3
"""Mac companion: export Private Relay token bundle from NSP's data-protection keychain.

Runs as root on the subscribed Mac, attaches frida to networkserviceproxy, enumerates
the com.apple.networkserviceproxy keychain access group, decodes NSKeyedArchiver token
stores, and writes a portable bundle.json the cross-platform client consumes.

Usage: sudo companion_export.py [--out bundle.json] [--host 0.0.0.0 --port 8443]
"""
import argparse, base64, binascii, json, os, plistlib, sys, time

NSP = 'networkserviceproxy'
ACCESS_GROUP = 'com.apple.networkserviceproxy'

JS = r"""
function G(n){return Module.getGlobalExportByName(n)}
const CFStringCreateWithCString = new NativeFunction(G('CFStringCreateWithCString'), 'pointer', ['pointer', 'pointer', 'uint32']);
const CFDictionaryCreate = new NativeFunction(G('CFDictionaryCreate'), 'pointer', ['pointer', 'pointer', 'pointer', 'long', 'pointer', 'pointer']);
const CFArrayCreate = new NativeFunction(G('CFArrayCreate'), 'pointer', ['pointer', 'pointer', 'long', 'pointer']);
const SecItemCopyMatching = new NativeFunction(G('SecItemCopyMatching'), 'int', ['pointer', 'pointer']);
const CFStringGetLength = new NativeFunction(G('CFStringGetLength'), 'long', ['pointer']);
const CFStringGetCString = new NativeFunction(G('CFStringGetCString'), 'int', ['pointer', 'pointer', 'long', 'int']);
const CFDataGetLength = new NativeFunction(G('CFDataGetLength'), 'long', ['pointer']);
const CFDataGetBytePtr = new NativeFunction(G('CFDataGetBytePtr'), 'pointer', ['pointer']);
const CFDictionaryGetValue = new NativeFunction(G('CFDictionaryGetValue'), 'pointer', ['pointer', 'pointer']);
const CFDictionaryGetKeysAndValues = new NativeFunction(G('CFDictionaryGetKeysAndValues'), 'void', ['pointer','pointer','pointer']);
const CFDictionaryGetCount = new NativeFunction(G('CFDictionaryGetCount'), 'long', ['pointer']);
const CFGetTypeID = new NativeFunction(G('CFGetTypeID'), 'long', ['pointer']);
const CFStringGetTypeID = new NativeFunction(G('CFStringGetTypeID'), 'long', []);
const CFDataGetTypeID = new NativeFunction(G('CFDataGetTypeID'), 'long', []);
const CFNumberGetTypeID = new NativeFunction(G('CFNumberGetTypeID'), 'long', []);
const CFBooleanGetTypeID = new NativeFunction(G('CFBooleanGetTypeID'), 'long', []);
const CFDateGetTypeID = new NativeFunction(G('CFDateGetTypeID'), 'long', []);
const CFDictionaryGetTypeID = new NativeFunction(G('CFDictionaryGetTypeID'), 'long', []);
const CFArrayGetTypeID = new NativeFunction(G('CFArrayGetTypeID'), 'long', []);
const CFArrayGetCount = new NativeFunction(G('CFArrayGetCount'), 'long', ['pointer']);
const CFArrayGetValueAtIndex = new NativeFunction(G('CFArrayGetValueAtIndex'), 'pointer', ['pointer', 'long']);
const CFDateGetTimeIntervalSinceDate = new NativeFunction(G('CFDateGetTimeIntervalSinceDate'), 'double', ['pointer','pointer']);
const CFAbsoluteTimeGetCurrent = new NativeFunction(G('CFAbsoluteTimeGetCurrent'), 'double', []);
function cfsym(n){ const a=G(n); try{ return a.readPointer(); }catch(e){ return a; } }
function cfs(s){ return CFStringCreateWithCString(NULL, Memory.allocUtf8String(s), 0x08000100); }
function cfpy(p, depth) {
  if (!p || p.isNull()) return null;
  const t = +CFGetTypeID(p);
  if (depth === 0) send('DBG0 p=' + p + ' t=' + t + ' dictID=' + CFDictionaryGetTypeID() + ' arrID=' + CFArrayGetTypeID());
  if (t === +CFStringGetTypeID()) { const len=+CFStringGetLength(p); const b=Memory.alloc(len*4+16); CFStringGetCString(p,b,len*4+8,0x08000100); return b.readUtf8String(); }
  if (t === +CFDataGetTypeID()) { const len=+CFDataGetLength(p); if(len>2000000) return '<too big>'; const buf=CFDataGetBytePtr(p).readByteArray(len); return {__b64__: base64FromArrayBuffer(buf)}; }
  if (t === +CFNumberGetTypeID()) { const d=new NativeFunction(G('CFNumberGetValue'),'int',['pointer','long','pointer']); const out=Memory.alloc(8); d(p, 4 /*double? use long*/ , out); return out.readDouble(); }
  if (t === +CFBooleanGetTypeID()) { return p.toString() === cfsym('kCFBooleanTrue').toString(); }
  if (t === +CFDateGetTypeID()) { return {__date__: CFAbsoluteTimeGetCurrent() - CFDateGetTimeIntervalSinceDate(p, NULL)}; }
  send('CMP t=' + t + ' dictID=' + CFDictionaryGetTypeID() + ' eq=' + (t === +CFDictionaryGetTypeID()));
  if (t === +CFDictionaryGetTypeID()) {
    send('DBG dict hit depth=' + depth + ' n=' + CFDictionaryGetCount(p));
    if (depth > 6) return '<deep>';
    const n = +CFDictionaryGetCount(p);
    const keys = Memory.alloc(n*Process.pointerSize), vals = Memory.alloc(n*Process.pointerSize);
    CFDictionaryGetKeysAndValues(p, keys, vals);
    const o = {};
    for (let i=0;i<n;i++) {
      let k, v;
      try { k = cfpy(keys.add(i*Process.pointerSize).readPointer(), depth+1); } catch (e) { k = '<kerr ' + e + '>'; }
      try { v = cfpy(vals.add(i*Process.pointerSize).readPointer(), depth+1); } catch (e) { v = '<verr ' + e + '>'; }
      send('KV depth=' + depth + ' key=' + JSON.stringify(k) + ' val=' + JSON.stringify(v).slice(0, 100));
      o[k] = v;
    }
    return o;
  }
  if (t === +CFArrayGetTypeID()) { const n=+CFArrayGetCount(p); const a=[]; for(let i=0;i<n;i++) a.push(cfpy(CFArrayGetValueAtIndex(p,i), depth+1)); return a; }
  return '<type ' + t + '>';
}
const B64CHARS = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/';
function base64FromArrayBuffer(buf) {
  const bytes = new Uint8Array(buf); let s = '';
  for (let i = 0; i < bytes.length; i++) s += String.fromCharCode(bytes[i]);
  let out = '';
  for (let i = 0; i < s.length; i += 3) {
    const b0 = s.charCodeAt(i), b1 = i+1 < s.length ? s.charCodeAt(i+1) : 0, b2 = i+2 < s.length ? s.charCodeAt(i+2) : 0;
    out += B64CHARS[b0 >> 2] + B64CHARS[((b0 & 3) << 4) | (b1 >> 4)];
    out += i+1 < s.length ? B64CHARS[((b1 & 15) << 2) | (b2 >> 6)] : '=';
    out += i+2 < s.length ? B64CHARS[b2 & 63] : '=';
  }
  return out;
}
// enumerate every generic-password item in the NSP access group
const keys = Memory.alloc(4*Process.pointerSize), vals = Memory.alloc(4*Process.pointerSize);
keys.writePointer(cfsym('kSecClass')); vals.writePointer(cfsym('kSecClassGenericPassword'));
keys.add(Process.pointerSize).writePointer(cfsym('kSecAttrAccessGroup')); vals.add(Process.pointerSize).writePointer(cfs('com.apple.networkserviceproxy'));
keys.add(2*Process.pointerSize).writePointer(cfsym('kSecMatchLimit')); vals.add(2*Process.pointerSize).writePointer(cfsym('kSecMatchLimitAll'));
keys.add(3*Process.pointerSize).writePointer(cfsym('kSecReturnAttributes')); vals.add(3*Process.pointerSize).writePointer(cfsym('kCFBooleanTrue'));
const q = CFDictionaryCreate(NULL, keys, vals, 4, G('kCFTypeDictionaryKeyCallBacks'), G('kCFTypeDictionaryValueCallBacks'));
const out = Memory.alloc(Process.pointerSize);
const st = SecItemCopyMatching(q, out);
send('ENUM status=' + st);
if (st === 0) {
  const list = out.readPointer();
  const n = +CFArrayGetCount(list);
  send('items=' + n);
  const items = [];
  for (let i = 0; i < n; i++) {
    const attrs = CFArrayGetValueAtIndex(list, i);
    const item = cfpy(attrs, 0);
    items.push(item);
  }
  for (const it of items) { send('ITEM ' + JSON.stringify({svce: it['svce'], labl: it['labl'], acct: it['acct'], agrp: it['agrp'], class: it['class']})); }
  send({ev:'attrs', items: items});
  // fetch data for each (svce,label) pair that looks like ours
  const datas = [];
  for (const it of items) {
    const label = it['labl'] || it['svce'] || '';
    const acct = it['acct'] || '';
    send('TRY ' + label + ' svc=' + (it['svce']||''));
    if (!/ProxyToken|PrivacyProxy|Token/i.test(label + acct)) continue;
    const k2 = Memory.alloc(6*Process.pointerSize), v2 = Memory.alloc(6*Process.pointerSize);
    let c = 0;
    const add = (k, v) => { k2.add(c*Process.pointerSize).writePointer(k); v2.add(c*Process.pointerSize).writePointer(v); c++; };
    add(cfsym('kSecClass'), cfsym('kSecClassGenericPassword'));
  add(cfsym('kSecUseDataProtectionKeychain'), cfsym('kCFBooleanTrue'));
    add(cfsym('kSecAttrAccessGroup'), cfs('com.apple.networkserviceproxy'));
    add(cfsym('kSecAttrLabel'), cfs(label));
    add(cfsym('kSecUseDataProtectionKeychain'), cfsym('kCFBooleanTrue'));
    add(cfsym('kSecReturnData'), cfsym('kCFBooleanTrue'));
    const q2 = CFDictionaryCreate(NULL, k2, v2, c, G('kCFTypeDictionaryKeyCallBacks'), G('kCFTypeDictionaryValueCallBacks'));
    const o2 = Memory.alloc(Process.pointerSize);
    const st2 = SecItemCopyMatching(q2, o2);
    send('LOOK ' + label + ' st=' + st2);
    if (st2 === 0) {
      const d = o2.readPointer();
      const len = +CFDataGetLength(d);
      const buf = CFDataGetBytePtr(d).readByteArray(len);
      datas.push({svce: it['svce'], acct: acct, labl: it['labl'], len: len, b64: base64FromArrayBuffer(buf)});
      send('DATA ' + (it['svce']||'') + '/' + acct + ' len=' + len);
    } else send('DATAFAIL ' + (it['svce']||'') + '/' + acct + ' st=' + st2);
  }
  send({ev:'data', items: datas});
}
"""

def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('--out', default='bundle.json')
    ap.add_argument('--pid', type=int, default=0)
    a = ap.parse_args()
    import frida
    pid = a.pid
    if not pid:
        out = os.popen(f"pgrep -x {NSP} | head -1").read().strip()
        pid = int(out)
    attrs, datas = [], []
    def on_msg(m, d):
        p = m.get('payload')
        if isinstance(p, str):
            if p.startswith('ITEM '):
                try: attrs.append(json.loads(p[5:]))
                except Exception: pass
            print('[ns]', p[:200], file=sys.stderr)
        elif isinstance(p, dict):
            if p.get('ev') == 'attrs':
                attrs.extend(p['items'])
                import json as _j
                open('/tmp/dp_items.json','w').write(_j.dumps(p['items'], indent=1))
            elif p.get('ev') == 'data': datas.extend(p['items'])
    s = frida.attach(pid)
    sc = s.create_script(JS)
    sc.on('message', on_msg)
    sc.load()
    time.sleep(4)
    s.detach()

    bundle = {'version': 1, 'exported': time.strftime('%Y-%m-%dT%H:%M:%SZ', time.gmtime()), 'stores': [], 'baa_cert_der_b64': None}
    for it in datas:
        raw = base64.b64decode(it['b64'])
        entry = {'svce': it['svce'], 'acct': it['acct'], 'label': it['labl'], 'len': it['len']}
        try:
            pl = plistlib.loads(raw)
            objs = pl['$objects']
            root = objs[pl['$top']['root'].data]['NS.objects']
            toks = []
            for ref in root:
                try:
                    t = objs[ref.data]
                    if 'tokenArray' in t:
                        arr = objs[t['tokenArray'].data]['NS.objects']
                        exp = t.get('tokenExpirationDate')
                        expv = None
                        if exp is not None:
                            e = objs[exp.data]
                            expv = e if isinstance(e, (int, float)) else None
                        blobs = []
                        for tr in arr:
                            blobs.append(base64.urlsafe_b64encode(objs[tr.data]['NS.data']).rstrip(b'=').decode())
                        toks.append({'blobs': blobs, 'exp_apple_epoch': expv})
                except Exception as ex:
                    entry.setdefault('parse_notes', []).append(str(ex))
            entry['tokens'] = toks
        except Exception as ex:
            entry['error'] = str(ex)
            entry['raw_b64'] = it['b64']
        bundle['stores'].append(entry)
    json.dump(bundle, open(a.out, 'w'), indent=1)
    n = sum(len(t.get('blobs', [])) for s2 in bundle['stores'] for t in s2.get('tokens', []))
    print(f"bundle {a.out}: {len(bundle['stores'])} stores, {n} token blobs", file=sys.stderr)

if __name__ == '__main__':
    main()
