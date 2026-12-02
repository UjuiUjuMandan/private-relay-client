import subprocess, struct, time, select, os, sys
from hpack import Encoder, Decoder
enc=Encoder(); dec=Decoder()
def frame(t,f,s,p=b""): return struct.pack(">I",len(p))[1:]+bytes([t,f])+struct.pack(">I",s)+p
P=b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n"
V=int(sys.argv[1]) if len(sys.argv)>1 else 0
T=open('/tmp/fresh_fastly_token').read().strip()
K=open('/tmp/fresh_fastly_kid').read().strip()
HOST="167.82.123.177"; SN="us-pst.exp.fastly-masque.net"
AUTH="api.github.com:443"; GH="wx4f"
forms=[
 f"PrivateToken token={T}",
 f'PrivateToken token="{T}", key-id="{K}"',
 f"PrivateToken token={T}, key-id={K}",
 f"PrivacyToken token={T}",
]
n,v=("proxy-authorization",forms[V])
sc=subprocess.Popen(["openssl","s_client","-quiet","-connect",f"{HOST}:2495","-servername",SN,"-alpn","h2"],stdin=subprocess.PIPE,stdout=subprocess.PIPE,stderr=subprocess.DEVNULL)
hdrs=[(":method","CONNECT"),(":authority",AUTH),(n,v),("sec-ch-geohash",GH)]
sc.stdin.write(P+frame(4,0,0,struct.pack(">HI",2,1))+frame(1,0x4,1,enc.encode(hdrs)));sc.stdin.flush()
print(f"v{V}: {v[:70]}")
buf=b"";acked=False;t0=time.time()
while time.time()-t0<20:
    r,_,_=select.select([sc.stdout],[],[],0.5)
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
            if fl&1:print("(END_STREAM)")
        elif t==4 and not fl&1 and not acked:
            sc.stdin.write(frame(4,1,0));sc.stdin.flush();acked=True
        elif t==3:print("RST",p.hex())
        elif t==7:print("GOAWAY",p.hex())
        elif t==0:print("*** DATA — TUNNEL! len",len(p))
        if t in (1,3,7):
            sc.kill();sys.exit()
sc.kill();print("silence/end")
