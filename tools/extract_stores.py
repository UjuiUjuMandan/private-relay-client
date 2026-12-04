#!/usr/bin/env python3
"""extract_stores.py — reassemble the ProxyToken store dumps that the policyblock
dylib pours into the unified log ([pb-cap] STORE|<acct>|<len>|cNNN/MMM <hex>),
parse each NSKeyedArchiver token store, and emit a relayd bundle v1.

Usage: extract_stores.py [bundle_out] (default tokens/bundle_fresh.json)
"""
import plistlib, re, subprocess, sys, json, base64, time, binascii
from collections import defaultdict

OUT = sys.argv[1] if len(sys.argv) > 1 else 'tokens/bundle_fresh.json'

log = subprocess.run(
    ['/usr/bin/log', 'show', '--last', '30m', '--style', 'compact',
     '--predicate', 'process == "networkserviceproxy"'],
    capture_output=True, text=True).stdout

# STORE|<acct>|<len>|cNNN/MMM <hex>   (chunked at 900 hex chars)
pat = re.compile(
    r'\[pb-cap\] STORE\|([^|]+)\|(\d+)\|c(\d+)/(\d+) ([0-9a-f]+)')
stores = defaultdict(dict)   # (acct, len) -> {chunkidx: hex}
for line in log.splitlines():
    m = pat.search(line)
    if not m:
        continue
    acct, ln, ci, cn, hexv = m.group(1), int(m.group(2)), int(m.group(3)), int(m.group(4)), m.group(5)
    stores[(acct, ln)][ci] = hexv

complete = {}
for (acct, ln), chunks in stores.items():
    if len(chunks) == cn_max if (cn_max := max(chunks, default=0)) else False:
        pass
for (acct, ln), chunks in list(stores.items()):
    total = max(chunks)
    if sorted(chunks) != list(range(1, total + 1)):
        continue  # incomplete run
    data = binascii.unhexlify(''.join(chunks[i] for i in range(1, total + 1)))
    if len(data) != ln:
        continue
    complete[acct] = data   # keep the LAST complete dump per account

print('complete stores:', {k: len(v) for k, v in complete.items()})

out_stores = []
for acct, data in sorted(complete.items()):
    try:
        pl = plistlib.loads(data)
    except Exception as e:
        print(acct, 'plist parse fail:', e)
        continue
    o = pl.get('$objects', [])
    # the store archive: objects contain {NS.data} token blobs and the
    # {tokenExpirationDate: {NS.time}} entry — no need to walk the refs
    blobs = [ob['NS.data'] for ob in o
             if isinstance(ob, dict) and 'NS.data' in ob
             and isinstance(ob['NS.data'], (bytes, bytearray))
             and len(ob['NS.data']) >= 34]
    if not blobs:
        print(acct, 'no token blobs')
        continue
    exp = 0.0
    for ob in o:
        if isinstance(ob, dict) and 'tokenExpirationDate' in ob:
            ed = ob['tokenExpirationDate']
            while isinstance(ed, plistlib.UID):
                ed = o[ed.data]
            if isinstance(ed, dict) and 'NS.time' in ed:
                exp = float(ed['NS.time'])
            break
    b64s = [base64.urlsafe_b64encode(bytes(b)).decode().rstrip('=') for b in blobs]
    out_stores.append({'svce': 'com.apple.mobileactivationd', 'acct': acct,
                       'label': acct,
                       'tokens': [{'blobs': b64s, 'exp_apple_epoch': int(exp)}]})
    print(acct, '->', len(b64s), 'tokens, exp_apple_epoch', exp)

if not out_stores:
    sys.exit('no token stores extracted')
bundle = {'version': 1, 'exported': time.strftime('%Y-%m-%dT%H:%M:%SZ'),
          'stores': out_stores}
json.dump(bundle, open(OUT, 'w'), indent=1)
print('wrote', OUT)
