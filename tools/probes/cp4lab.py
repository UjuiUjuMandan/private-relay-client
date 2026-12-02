#!/usr/bin/env python3
"""Direct h2 CONNECT-UDP lab against cp4.cloudflare.com (RPK TLS), testing
redemption header variants with the harvested CloudFlare RSABSSA tokens."""
import subprocess, struct, time, select, base64, plistlib, os, sys
from hpack import Encoder, Decoder

FWD_PORT = int(os.environ.get("FWD_PORT","36960"))
UPSTREAM = "127.0.0.1:8763"
FWD = "/Users/v/git/private-relay-client/tools/socksfwd/fwd"
enc = Encoder(); dec = Decoder()

def frame(t, flags, sid, payload=b""):
    return struct.pack(">I", len(payload))[1:] + bytes([t, flags]) + struct.pack(">I", sid) + payload

PREFACE = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n"

def load_token(acct, group=0):
    pl = plistlib.load(open(f"/tmp/iprtok/dec/{acct}.plist", "rb"))
    objs = pl["$objects"]
    root = objs[pl["$top"]["root"].data]["NS.objects"]
    tok = objs[root[group].data]
    arr = objs[tok["tokenArray"].data]["NS.objects"]
    return objs[arr[0].data]["NS.data"]

def variants(tok, kid):
    tu = base64.urlsafe_b64encode(tok).rstrip(b"=").decode()
    ku = base64.urlsafe_b64encode(kid).rstrip(b"=").decode()
    ts, ks = base64.b64encode(tok).decode(), base64.b64encode(kid).decode()
    return [
        ("proxy-authorization", f'PrivateToken token="{tu}", key-id="{ku}"'),
        ("proxy-authorization", f'PrivateToken token="{ts}", key-id="{ks}"'),
        ("proxy-authorization", f'PrivateToken token="{tu}", key_id="{ku}"'),
        ("proxy-authorization", f'PrivateToken token="{ts}"'),
        ("proxy-authorization", f'PrivateToken token={tu}, key-id={ku}'),
        ("authorization", f'PrivateToken token="{tu}", key-id="{ku}"'),
    ]

def run(acct, grp, vi, extra_env):
    fwd = subprocess.Popen([FWD, f"127.0.0.1:{FWD_PORT}", UPSTREAM],
                           stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    time.sleep(0.5)
    sc = subprocess.Popen(
        ["openssl","s_client","-quiet","-connect","cp4.cloudflare.com:443",
         "-proxy",f"127.0.0.1:{FWD_PORT}","-servername","cp4.cloudflare.com",
         "-alpn","h2","-enable_server_rpk","-tls1_3"],
        stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL)
    tok = load_token(acct, grp); kid = tok[1:33]
    n, v = variants(tok, kid)[vi]
    hdrs = [(":method","CONNECT"),(":protocol","connect-udp"),(":scheme","https"),
            (":authority","cp4.cloudflare.com:443"),
            (":path","/.well-known/masque/udp/1.1.1.1/53/"),(n,v)]
    sc.stdin.write(PREFACE + frame(4,0,0,struct.pack(">HI",2,1)) + frame(1,0x5,1,enc.encode(hdrs)))
    sc.stdin.flush()
    tag = f"{acct}[{grp}] v{vi} {n}"
    buf=b""; acked=False; out=[]; deadline=time.time()+7
    while time.time()<deadline:
        r,_,_=select.select([sc.stdout],[],[],0.4)
        if not r: continue
        d=sc.stdout.read1(16384)
        if not d: out.append("EOF"); break
        buf+=d
        while len(buf)>=9:
            ln=int.from_bytes(buf[:3],"big"); t=buf[3]; fl=buf[4]
            if len(buf)<9+ln: break
            p=buf[9:9+ln]; buf=buf[9+ln:]
            if t==1 and not fl&0x20:
                try: hh=dec.decode(p); out.append(("HDRS",hh))
                except Exception as e: out.append(("HDRSERR",str(e)))
            elif t==4 and not fl&1 and not acked:
                sc.stdin.write(frame(4,1,0)); sc.stdin.flush(); acked=True
            elif t==3: out.append(("RST",p.hex()))
            elif t==7: out.append(("GOAWAY",p.hex()))
            elif t==0: out.append(("DATA",len(p),p[:40].hex()))
            else: out.append((t,fl))
            if t in (1,3,7):
                sc.kill(); fwd.kill()
                print(f"[{tag}] ->", out); return
    sc.kill(); fwd.kill()
    print(f"[{tag}] -> timeout", out)

acct = os.environ.get("TOKACCT","CloudFlare")
grp = int(os.environ.get("TOKGRP","0"))
vi = int(sys.argv[1]) if len(sys.argv)>1 else 0
run(acct, grp, vi, None)
