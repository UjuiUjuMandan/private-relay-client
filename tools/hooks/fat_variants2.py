import subprocess, sys, time, re
exec(open('/Users/v/git/private-relay-client/tools/probes/fat_variants.py').read().split("variants = {")[0])
import os
top = split(body); att = top[2][1]; req = top[3][1]
r3 = split(req)
# F: new nonce (f2 inside request)
req_F = field(1, r3[1][1]) + field(2, os.urandom(32)) + field(4, r3[4][1]) + b''.join(field(5, r3[5][1][i*259:(i+1)*259]) for i in range(32))
# need proper re-split of repeated f5: rebuild from raw bytes instead
def fields_list(b):
    off=0; out=[]
    while off < len(b):
        key=0; shift=0
        while True:
            c=b[off]; off+=1; key|=(c&0x7f)<<shift; shift+=7
            if not c&0x80: break
        ln=0; shift=0
        while True:
            c=b[off]; off+=1; ln|=(c&0x7f)<<shift; shift+=7
            if not c&0x80: break
        out.append((key>>3, b[off:off+ln])); off+=ln
    return out
fl = fields_list(req)
# F: replace nonce
req_F = b''.join(field(n, os.urandom(32) if (n==2) else p) for n,p in fl)
# G: drop 2 blinded messages (30 instead of 32)
cnt = [0]
def keep(n,p):
    if n==5:
        cnt[0]+=1
        return cnt[0] <= 30
    return True
req_G = b''.join(field(n,p) for n,p in fl if keep(n,p))
variants = {
  'F_newnonce_sameattest': b'\x08\x01' + field(2, att) + field(3, req_F),
  'G_30blinded_sameattest': b'\x08\x01' + field(2, att) + field(3, req_G),
}
hdr = ['-H', f'X-Mask-Subscription-Token: {jwt}', '-H', 'X-Mask-User-Tier: SUBSCRIBER', '-H', 'Retry-Attempt: 0', '-H', 'X-Mask-Client-Info: <Mac17,3> <macOS;26.6;25G72>']
for name, b in variants.items():
    open(f'/tmp/fat_{name}.bin','wb').write(b)
    r = subprocess.run(['curl','-s','--http2','--max-time','20','-o',f'/tmp/fat_{name}.resp','-w','%{http_code}','-X','POST',*hdr,'--data-binary',f'@/tmp/fat_{name}.bin','https://mask-api.icloud.com/prod/v1/fetchAuthTokens'],capture_output=True,text=True)
    resp = open(f'/tmp/fat_{name}.resp','rb').read()
    print(f'{name:26s} http={r.stdout} resp={len(resp)}B')
    time.sleep(1.5)
# parse response A
ra = open('/tmp/fat_A_replay_exact.resp','rb').read()
topr = fields_list(ra)
print('response top-level fields:', [(n,len(p)) for n,p in topr])
for n,p in topr:
    if len(p) > 100:
        inner = fields_list(p)
        print(f'  f{n} inner:', [(a,len(q)) for a,q in inner][:6], '... total', len(inner))
