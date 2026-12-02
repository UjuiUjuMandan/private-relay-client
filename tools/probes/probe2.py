#!/usr/bin/env python3
"""stage1 CONNECT (plain, RFC9577 b64url CF token) -> if no 200, probe whether
the tunnel is silently established by running openssl s_client to cp4 through it."""
import subprocess, struct, sys, time, select, base64, plistlib, os
from hpack import Encoder, Decoder

FWD_PORT = int(os.environ.get("FWD_PORT","36950"))
UPSTREAM = "127.0.0.1:8763"
FWD = "/Users/v/git/private-relay-client/tools/socksfwd/fwd"
enc = Encoder(); dec = Decoder()

def frame(t, flags, sid, payload=b""):
    return struct.pack(">I", len(payload))[1:] + bytes([t, flags]) + struct.pack(">I", sid) + payload

PREFACE = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n" + frame(4, 0, 0, struct.pack(">HI", 2, 1))

def load_token(acct, group=0):
    pl = plistlib.load(open(f"/tmp/iprtok/dec/{acct}.plist", "rb"))
    objs = pl["$objects"]
    root = objs[pl["$top"]["root"].data]["NS.objects"]
    tok = objs[root[group].data]
    arr = objs[tok["tokenArray"].data]["NS.objects"]
    return objs[arr[0].data]["NS.data"]

fwd = subprocess.Popen([FWD, f"127.0.0.1:{FWD_PORT}", UPSTREAM],
                       stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
time.sleep(0.5)
sc1 = subprocess.Popen(
    ["openssl","s_client","-quiet","-connect","mask-h2.icloud.com:443",
     "-proxy",f"127.0.0.1:{FWD_PORT}","-servername","mask-h2.icloud.com",
     "-alpn","h2","-enable_server_rpk","-tls1_3"],
    stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL)

tok = load_token(os.environ.get("TOKACCT","CloudFlare"), int(os.environ.get("TOKGRP","0")))
kid = tok[1:33]
tu = base64.urlsafe_b64encode(tok).rstrip(b"=").decode()
ku = base64.urlsafe_b64encode(kid).rstrip(b"=").decode()
hdrs = [(":method","CONNECT"),(":authority","cp4.cloudflare.com:443"),
        ("proxy-authorization", f'PrivateToken token="{tu}", key-id="{ku}"')]
sc1.stdin.write(PREFACE + frame(1, 0x4, 1, enc.encode(hdrs))); sc1.stdin.flush()
print("sent CONNECT w/ CF token (b64url RFC9577 style)")

buf=b""; got_headers=False; deadline=time.time()+6
while time.time()<deadline:
    r,_,_=select.select([sc1.stdout],[],[],0.4)
    if not r: continue
    d=sc1.stdout.read1(16384)
    if not d: break
    buf+=d
    # ack settings on first chunk
    while len(buf)>=9:
        ln=int.from_bytes(buf[:3],"big"); t=buf[3]; fl=buf[4]
        sid=int.from_bytes(buf[5:9],"big")&0x7fffffff
        if len(buf)<9+ln: break
        p=buf[9:9+ln]; buf=buf[9+ln:]
        name={0:"DATA",1:"HEADERS",3:"RST",4:"SETTINGS",7:"GOAWAY"}.get(t,str(t))
        info=""
        if t==1 and not fl&0x20:
            try: info=str(dec.decode(p))
            except Exception as e: info=f"<{e}>"
        print(f"[s1] <- {name} fl={fl:#x} {info}")
        if t==4 and not fl&1:
            sc1.stdin.write(frame(4,1,0)); sc1.stdin.flush()
        if t==1:
            got_headers=True; break
        if t in (3,7):
            got_headers=False; deadline=0; break

if deadline:
    print("=== nesting s_client->cp4 through stage1 pipe ===")
    sc2 = subprocess.Popen(
        ["openssl","s_client","-brief","-connect","cp4.cloudflare.com:443",
         "-servername","cp4.cloudflare.com","-alpn","h2","-enable_server_rpk","-tls1_3"],
        stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    # wire: sc2.stdout -> sc1.stdin ; sc1.stdout -> sc2.stdin ; tap sc2 stdout for TLS state via stderr? use -brief on stderr instead
    sc2.kill()
    sc2 = subprocess.Popen(
        ["openssl","s_client","-brief","-connect","cp4.cloudflare.com:443",
         "-servername","cp4.cloudflare.com","-alpn","h2","-enable_server_rpk","-tls1_3"],
        stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    # pump threads
    import threading
    def p21():  # sc1.stdout -> sc2.stdin
        try:
            while True:
                d=sc1.stdout.read1(16384)
                if not d: break
                sc2.stdin.write(d); sc2.stdin.flush()
        except Exception: pass
    def p12():  # sc2.stdout -> sc1.stdin
        try:
            while True:
                d=sc2.stdout.read1(16384)
                if not d: break
                sc1.stdin.write(d); sc1.stdin.flush()
        except Exception: pass
    threading.Thread(target=p21,daemon=True).start()
    threading.Thread(target=p12,daemon=True).start()
    t2=time.time()
    while time.time()-t2<12:
        r,_,_=select.select([sc2.stderr],[],[],0.5)
        if r:
            d=sc2.stderr.readline()
            if not d: break
            print("[sc2]", d.decode(errors="replace").rstrip())
            if "Protocol version" in d.decode(errors="replace") or "Cipher is" in d.decode(errors="replace") or "Cipher" in d.decode(errors="replace"):
                pass
    sc2.kill()
sc1.kill(); fwd.kill()
