#!/usr/bin/env python3
"""Build a relayd token bundle from the token_xpc hook log.

Parses the JSON-lines log produced by tools/hooks/token_xpc.py (xpc_data_create
captures inside networkserviceproxy), dedupes blobs, cryptographically attributes
each RSABSSA token to its vendor by verifying sig^e mod n against the vendor's
token_key from config-home/servers.json, and writes a bundle v1.

Usage: python3 tools/build_bundle.py [hook.log] [--out tokens/bundle.json]
                                    [--config config-home/servers.json]
"""
import argparse, base64, hashlib, json, sys
from cryptography.hazmat.primitives import serialization

TOKEN_LENS = (321, 354)


def pss_em_valid(em: bytes) -> bool:
    """True if em looks like a valid EMSA-PSS (SHA-384, salt 48) encoded message."""
    h = hashlib.sha384
    hlen = 48
    if em[-1] != 0xBC:
        return False
    H = em[-1 - hlen:-1]
    db = bytearray(em[:-1 - hlen])

    def mgf1(seed, length):
        out = b''
        c = 0
        while len(out) < length:
            out += h(seed + c.to_bytes(4, 'big')).digest()
            c += 1
        return out[:length]

    mask = mgf1(H, len(db))
    for i in range(len(db)):
        db[i] ^= mask[i]
    em_bits = len(em) * 8 - 1
    if em_bits % 8:
        db[0] &= 0xFF >> (8 - em_bits % 8)
    return 1 in db


def attribute_vendor(blob: bytes, keys: dict) -> str:
    """321B RSABSSA blob: sig = blob[65:], verify under each vendor key."""
    sig = blob[65:321]
    for vendor, key in keys.items():
        pn = key.public_numbers()
        em = pow(int.from_bytes(sig, 'big'), pn.e, pn.n).to_bytes(256, 'big')
        if pss_em_valid(em):
            return vendor
    return None


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('log', nargs='?', default='/tmp/xpchook2.log')
    ap.add_argument('--out', default='tokens/bundle.json')
    ap.add_argument('--config', default='config-home/servers.json')
    args = ap.parse_args()

    uniq = {}
    for line in open(args.log):
        try:
            d = json.loads(line)
        except Exception:
            continue
        if 'hex' in d and d.get('len') in TOKEN_LENS:
            b = bytes.fromhex(d['hex'])
            uniq.setdefault(b.hex(), b)
    if not uniq:
        sys.exit('no token blobs in log — run tools/hooks/token_xpc.py first')

    cfg = json.load(open(args.config))
    keys = {}
    for s in cfg:
        tk = s.get('token_key') or {}
        if tk.get('spki_b64') and s['vendor'] not in keys:
            keys[s['vendor']] = serialization.load_der_public_key(
                base64.b64decode(tk['spki_b64']))

    buckets = {}
    for blob in uniq.values():
        if blob[:2] == b'\x00\x02':
            vendor = 'Apple_Relay'
        else:
            vendor = attribute_vendor(blob, keys)
            if vendor is None:
                print('unattributed keyID %s (config stale? refetch config)' % blob[1:5].hex(),
                      file=sys.stderr)
                continue
        buckets.setdefault(vendor, [])
        b64 = base64.urlsafe_b64encode(blob).decode().rstrip('=')
        if b64 not in buckets[vendor]:
            buckets[vendor].append(b64)

    # expiry: newest observed Apple-epoch expiry (ms unix − Apple epoch offset)
    exp_apple = 817993618.0
    try:
        import re
        best = 0
        for line in open('/tmp/memtok4.log'):
            m = re.search(r'tokenExpiryTimestamp = (\d+)', line)
            if m:
                best = max(best, int(m.group(1)))
        if best:
            exp_apple = best / 1000.0 - 978307200
    except OSError:
        pass

    bundle = {'version': 1, 'exported': __import__('datetime').datetime.utcnow().strftime('%Y-%m-%dT%H:%M:%SZ'),
              'stores': [{'svce': 'com.apple.mobileactivationd', 'acct': v, 'label': v,
                          'tokens': [{'blobs': blobs, 'exp_apple_epoch': exp_apple}]}
                         for v, blobs in sorted(buckets.items())]}
    json.dump(bundle, open(args.out, 'w'), indent=1)
    print('wrote %s: %s (exp_apple=%.0f)' % (
        args.out, {v: len(b) for v, b in buckets.items()}, exp_apple))


if __name__ == '__main__':
    main()
