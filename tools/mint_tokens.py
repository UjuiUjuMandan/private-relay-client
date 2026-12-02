#!/usr/bin/env python3
"""Self-mint Privacy Relay vendor tokens with authType=TOKEN (JWT-only, no BAA).
RSABSSA (RFC 9474) blind → POST fetchAuthTokens → finalize + verify.
Usage: mint_tokens.py [--slen 48|0] [--n 16] [--device-id UUID] [--origin URL] [--vendor Fastly]
"""
import argparse, hashlib, json, os, re, subprocess, sys, time, base64
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding, rsa

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.abspath(os.path.join(HERE, '..'))

def varint(n):
    out = b''
    while True:
        b = n & 0x7f; n >>= 7
        out += bytes([b | (0x80 if n else 0)])
        if not n: return out
def fld(num, payload): return varint((num << 3) | 2) + varint(len(payload)) + payload
def parse(b):
    off = 0; out = []
    while off < len(b):
        key = 0; sh = 0
        while True:
            c = b[off]; off += 1; key |= (c & 0x7f) << sh; sh += 7
            if not c & 0x80: break
        f, wt = key >> 3, key & 7
        if wt == 0:
            v = 0; sh = 0
            while True:
                c = b[off]; off += 1; v |= (c & 0x7f) << sh; sh += 7
                if not c & 0x80: break
            out.append((f, v))
        elif wt == 2:
            ln = 0; sh = 0
            while True:
                c = b[off]; off += 1; ln |= (c & 0x7f) << sh; sh += 7
                if not c & 0x80: break
            out.append((f, b[off:off + ln])); off += ln
        else: raise ValueError('wt')
    return out

def mgf1(seed, length, hashfn):
    out = b''; counter = 0
    while len(out) < length:
        C = counter.to_bytes(4, 'big'); out += hashfn(seed + C).digest(); counter += 1
    return out[:length]

def emsa_pss_encode(msg, mbits, slen, hashfn=hashlib.sha384, salt=None):
    emlen = (mbits + 7) // 8
    hlen = hashfn().digest_size
    H_m = hashfn(msg).digest()
    if emlen < hlen + slen + 2: raise ValueError('encoding error')
    salt = os.urandom(slen) if salt is None else salt
    M = b'\x00' * 8 + H_m + salt
    H = hashfn(M).digest()
    PS = b'\x00' * (emlen - slen - hlen - 2)
    DB = PS + b'\x01' + salt
    dbmask = mgf1(H, emlen - hlen - 1, hashfn)
    db = bytes(a ^ b for a, b in zip(DB, dbmask))
    return db + H + b'\xbc'

def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('--slen', type=int, default=48)
    ap.add_argument('--n', type=int, default=16)
    ap.add_argument('--device-id', default='E2D2B70F-4E45-5F4E-B71A-7E7A4950A8DB')
    ap.add_argument('--origin', default='https://us-pst.exp.fastly-masque.net:2495')
    ap.add_argument('--vendor', default='Fastly')
    ap.add_argument('--out', default=os.path.join(ROOT, 'research', 'selfminted_tokens.json'))
    a = ap.parse_args()

    servers = json.load(open(os.path.join(ROOT, 'config-us-sub', 'servers.json')))
    ent = next(s for s in servers if s['url'] == a.origin)
    tk = ent['token_key']
    spki = base64.b64decode(tk['spki_b64'] if isinstance(tk, dict) else tk)
    pk = serialization.load_der_public_key(spki)
    n_, e_ = pk.public_numbers().n, pk.public_numbers().e
    klen = (n_.bit_length() + 7) // 8
    jwt = open(os.path.join(ROOT, 'research', 'subscription_jwt.txt')).read().strip()

    toks = []
    for _ in range(a.n):
        msg = os.urandom(32)
        enc = emsa_pss_encode(msg, n_.bit_length(), a.slen)
        m = int.from_bytes(enc, 'big')
        r = int.from_bytes(os.urandom(klen), 'big') % (n_ - 1) + 1
        inv = pow(r, -1, n_)
        z = (m * pow(r, e_, n_)) % n_
        toks.append({'msg': msg, 'inv': inv, 'blinded': z.to_bytes(klen, 'big')})
    nonce = os.urandom(32)
    token_info = fld(1, a.origin.encode()) + fld(2, nonce)
    for t in toks: token_info += fld(3, t['blinded'])
    token_info += fld(4, a.vendor.encode())
    body = b'\x08\x02' + fld(3, token_info)
    print(f'body {len(body)}B  origin={a.origin} vendor={a.vendor} slen={a.slen} n={a.n}')

    open('/tmp/selfmint.bin', 'wb').write(body)
    hdr = ['-H', f'X-Mask-Subscription-Token: {jwt}', '-H', 'X-Mask-User-Tier: SUBSCRIBER', '-H', 'Retry-Attempt: 0',
           '-H', 'X-Mask-Client-Info: <Mac17,3> <macOS;26.6;25G72>',
           '-H', f'X-Mme-Device-Id: {a.device_id}',
           '-H', 'X-MMe-Client-Info: <Mac17,3> <macOS;26.6;25G72> <com.apple.AuthKit/1 (com.apple.networkserviceproxy/1.0)>',
           '-H', 'Content-Type: application/private-token-request',
           '-H', 'User-Agent: Transparent%20network%20proxy%20for%20Apple%20system%20services (unknown version) CFNetwork/1498 Darwin/25.6.0']
    for k in ('X-Apple-I-MD', 'X-Apple-I-MD-M', 'X-Apple-I-MD-RINFO', 'X-Apple-I-MD-LU', 'X-Apple-I-Client-Time'):
        v = os.environ.get(k.replace('-', '_'))
        if v: hdr += ['-H', f'{k}: {v}']
    if os.environ.get('ANI'):
        hdr += ['-H', 'Accept-Language: en-US', '-H', 'X-Apple-I-TimeZone: America/Los_Angeles']
    r = subprocess.run(['curl', '-s', '--http2', '--max-time', '30', '-o', '/tmp/selfmint.resp', '-w', '%{http_code}',
                        '-X', 'POST', *hdr, '--data-binary', '@/tmp/selfmint.bin',
                        'https://mask-api.icloud.com/prod/v1/fetchAuthTokens'], capture_output=True, text=True)
    resp = open('/tmp/selfmint.resp', 'rb').read()
    print('HTTP', r.stdout, 'resp', len(resp), 'B')
    if r.stdout != '200':
        print(resp[:300]); return 1
    top = parse(resp)
    print('response top:', [(f, v if isinstance(v, int) else f'<{len(v)}B>') for f, v in top])
    inner = parse(next(v for f, v in top if f == 1 and isinstance(v, bytes)))
    print('response inner:', [(f, v if isinstance(v, int) else (v if len(v) < 64 else f'<{len(v)}B>')) for f, v in inner][:6], '... count', len(inner))
    sigs = [v for f, v in inner if f == 2 and isinstance(v, bytes) and len(v) == klen]
    meta = [(f, v) for f, v in inner if not (f == 2 and isinstance(v, bytes) and len(v) == klen)]
    print('meta fields:', [(f, v if isinstance(v, int) else v.hex()[:80]) for f, v in meta])
    ok = 0; out = []
    for t, bs in zip(toks, sigs):
        s = (int.from_bytes(bs, 'big') * t['inv']) % n_
        sig = s.to_bytes(klen, 'big')
        try:
            pk.verify(sig, t['msg'], padding.PSS(mgf=padding.MGF1(hashes.SHA384()), salt_length=a.slen), hashes.SHA384())
            ok += 1; out.append({'msg': t['msg'].hex(), 'sig': sig.hex()})
        except Exception as e:
            pass
    print(f'*** FINALIZE: {ok}/{len(sigs)} signatures verify under RSABSSA-SHA384-PSS{"ZERO" if a.slen == 0 else ""}-Deterministic')
    json.dump({'vendor': a.vendor, 'origin': a.origin, 'slen': a.slen, 'verified': ok, 'tokens': out}, open(a.out, 'w'), indent=1)
    return 0

if __name__ == '__main__':
    sys.exit(main())
