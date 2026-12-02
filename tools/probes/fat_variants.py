#!/usr/bin/env python3
"""fetchAuthTokens variant probe: does the issuer require BAA attestation?
Uses the captured (still valid) subscription JWT + captured body; strips/edits fields."""
import subprocess, sys, re, json, base64, time

CAP = '/Users/v/git/private-relay-client/research/fetchAuthTokens_capture.log'
log = open(CAP).read()
jwt = open('/Users/v/git/private-relay-client/research/subscription_jwt.txt').read().strip()
pl = json.loads(base64.urlsafe_b64decode(jwt.split('.')[1] + '=='))
print('JWT exp in', int(pl['exp'] - time.time()), 's', file=sys.stderr)
body = open('/Users/v/git/private-relay-client/research/fetchAuthTokens_body.bin', 'rb').read()
assert body[:2] == b'\x08\x01'

def varint(n):
    out = b''
    while True:
        b = n & 0x7f; n >>= 7
        out += bytes([b | (0x80 if n else 0)])
        if not n: return out

def field(num, payload):
    return varint((num << 3) | 2) + varint(len(payload)) + payload

# split top-level: f1 varint, f2 attestation, f3 request
def split(b):
    off = 0; out = {}
    while off < len(b):
        key = 0; shift = 0
        while True:
            c = b[off]; off += 1; key |= (c & 0x7f) << shift; shift += 7
            if not c & 0x80: break
        f, wt = key >> 3, key & 7
        if wt == 0:
            v = 0; shift = 0
            while True:
                c = b[off]; off += 1; v |= (c & 0x7f) << shift; shift += 7
                if not c & 0x80: break
            out[f] = ('v', v)
        else:
            ln = 0; shift = 0
            while True:
                c = b[off]; off += 1; ln |= (c & 0x7f) << shift; shift += 7
                if not c & 0x80: break
            out[f] = ('b', b[off:off+ln]); off += ln
    return out

top = split(body)
att = top[2][1]; req = top[3][1]
variants = {
    'A_replay_exact': body,
    'B_auth1_no_attest': b'\x08\x01' + field(3, req),
    'C_auth0_no_attest': b'\x08\x00' + field(3, req),
    'D_auth2_no_attest': b'\x08\x02' + field(3, req),
    'E_auth3_no_attest': b'\x08\x03' + field(3, req),
}
hdr = ['-H', f'X-Mask-Subscription-Token: {jwt}', '-H', 'X-Mask-User-Tier: SUBSCRIBER',
       '-H', 'Retry-Attempt: 0', '-H', 'X-Mask-Client-Info: <Mac17,3> <macOS;26.6;25G72>']
for name, b in variants.items():
    open(f'/tmp/fat_{name}.bin', 'wb').write(b)
    r = subprocess.run(['curl', '-s', '--http2', '--max-time', '20', '-o', f'/tmp/fat_{name}.resp', '-w', '%{http_code}',
                        '-X', 'POST', *hdr, '--data-binary', f'@/tmp/fat_{name}.bin',
                        'https://mask-api.icloud.com/prod/v1/fetchAuthTokens'], capture_output=True, text=True)
    resp = open(f'/tmp/fat_{name}.resp', 'rb').read()
    print(f'{name:20s} http={r.stdout} resp={len(resp)}B  {resp[:120]!r}')
    time.sleep(1.5)
