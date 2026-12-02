import subprocess, struct, time, select, base64, plistlib, os, sys
from hpack import Encoder, Decoder
enc=Encoder(); dec=Decoder()
def frame(t,f,s,p=b""): return struct.pack(">I",len(p))[1:]+bytes([t,f])+struct.pack(">I",s)+p
P=b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n"
PORT=int(os.environ.get("FWD_PORT","36980"))
def load_token(acct,grp=0):
    pl=plistlib.load(open(f"/tmp/iprtok/dec/{acct}.plist","rb"));objs=pl["$objects"]
    root=objs[pl["$top"]["root"].data]["NS.objects"]
    tok=objs[root[grp].data];arr=objs[tok["tokenArray"].data]["NS.objects"]
    return objs[arr[0].data]["NS.data"]

tok=load_token(os.environ.get("TOKACCT","CloudFlare"))
kid=tok[1:33]
tu=base64.urlsafe_b64encode(tok).rstrip(b"=").decode()
ku=base64.urlsafe_b64encode(kid).rstrip(b"=").decode()
ts=base64.b64encode(tok).decode(); ks=base64.b64encode(kid).decode()
V=int(sys.argv[1]) if len(sys.argv)>1 else 0
variants=[
 ("proxy-authorization",f"Preshared {ts}"),
 ("proxy-authorization",f"Preshared {tu}"),
 ("proxy-authorization",ts),
 ("proxy-authorization",tu),
 ("proxy-authorization",f"Preshared {ks}"),
 ("authorization",f"Preshared {ts}"),
]
n,v=variants[V]
fwd=subprocess.Popen(["/Users/v/git/private-relay-client/tools/socksfwd/fwd",f"127.0.0.1:{PORT}","127.0.0.1:8763"],stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
time.sleep(0.5)
sc=subprocess.Popen(["openssl","s_client","-quiet","-connect","cp4.cloudflare.com:443","-proxy",f"127.0.0.1:{PORT}","-servername","cp4.cloudflare.com","-alpn","h2","-enable_server_rpk","-tls1_3"],stdin=subprocess.PIPE,stdout=subprocess.PIPE,stderr=subprocess.DEVNULL)
hdrs=[(":method","CONNECT"),(":authority","example.com:443"),(n,v)]
sc.stdin.write(P+frame(4,0,0,struct.pack(">HI",2,1))+frame(1,0x4,1,enc.encode(hdrs)));sc.stdin.flush()
print(f"v{V} {n}: {v[:70]}...")
buf=b"";acked=False;t0=time.time()
while time.time()-t0<8:
    r,_,_=select.select([sc.stdout],[],[],0.4)
    if not r:continue
    d=sc.stdout.read1(16384)
    if not d:print("EOF");break
    buf+=d
    while len(buf)>=9:
        ln=int.from_bytes(buf[:3],"big");t=buf[3];fl=buf[4]
        if len(buf)<9+ln:break
        p=buf[9:9+ln];buf=buf[9+ln:]
        if t==1 and not fl&0x20:
            try:print("HEADERS",dec.decode(p))
            except Exception as e:print("HERR",e)
        elif t==4 and not fl&1 and not acked:
            sc.stdin.write(frame(4,1,0));sc.stdin.flush();acked=True
        elif t==3:print("RST",p.hex())
        elif t==7:print("GOAWAY",p.hex())
        elif t==0:print("DATA",len(p),p[:60])
        if t in (1,3,7):
            sc.kill();fwd.kill();sys.exit()
sc.kill();fwd.kill();print("timeout")
