import subprocess, struct, sys, time, select
from hpack import Encoder, Decoder

FWD_PORT = int(sys.argv[1]); TARGET = sys.argv[2]; MODE = sys.argv[3]
UPSTREAM = "127.0.0.1:8763"
enc=Encoder(); dec=Decoder()

def frame(t, flags, sid, payload=b""):
    return struct.pack(">I",len(payload))[1:] + bytes([t,flags]) + struct.pack(">I",sid) + payload

def hdrs():
    if MODE=="get":
        return [(":method","GET"),(":scheme","https"),(":authority",TARGET),(":path","/")]
    if MODE=="connect":
        return [(":method","CONNECT"),(":scheme","https"),
                (":authority","cp4.cloudflare.com:443"),(":path","/")]
    return [(":method","CONNECT"),(":protocol","connect-udp"),(":scheme","https"),
            (":authority","cp4.cloudflare.com:443"),
            (":path","/.well-known/masque/udp/1.1.1.1/53/")]

fwd = subprocess.Popen(["/Users/v/git/private-relay-client/tools/socksfwd/fwd",
                        f"127.0.0.1:{FWD_PORT}", UPSTREAM],
                       stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
time.sleep(0.6)
ssl = subprocess.Popen(
    ["openssl","s_client","-quiet","-connect",f"{TARGET}:443","-proxy",f"127.0.0.1:{FWD_PORT}",
     "-servername",TARGET,"-alpn","h2","-enable_server_rpk","-tls1_3"],
    stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL)

flags_h = 0x5 if MODE=="get" else 0x4   # END_STREAM for GET
out  = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n"
out += frame(4,0,0,struct.pack(">HI",2,1))          # SETTINGS ENABLE_CONNECT_PROTOCOL
out += frame(1,flags_h,1,enc.encode(hdrs()))
ssl.stdin.write(out); ssl.stdin.flush()
print("sent:", hdrs())

buf=b""; acked=False; t_end=time.time()+12; got=0
while time.time()<t_end:
    r,_,_=select.select([ssl.stdout],[],[],0.4)
    if not r: continue
    data=ssl.stdout.read1(65536)
    if not data:
        print("<- EOF from s_client"); break
    buf+=data
    while len(buf)>=9:
        ln=int.from_bytes(buf[:3],"big"); t=buf[3]; fl=buf[4]
        sid=int.from_bytes(buf[5:9],"big")&0x7fffffff
        if len(buf)<9+ln: break
        p=buf[9:9+ln]; buf=buf[9+ln:]; got+=1
        name={0:"DATA",1:"HEADERS",3:"RST",4:"SETTINGS",6:"PING",7:"GOAWAY",8:"WINUPD"}.get(t,str(t))
        if t==1 and not (fl&0x20):
            try: print(f"<- HEADERS sid={sid} fl={fl:#x}", dec.decode(p))
            except Exception as e: print(f"<- HEADERS sid={sid} fl={fl:#x} <hperr {e}> raw={p[:80].hex()}")
        elif t==4:
            if fl&1: pass
            else:
                vals=[(int.from_bytes(p[i:i+2],'big'),int.from_bytes(p[i+2:i+4],'big')) for i in range(0,len(p)-3,4)]
                print(f"<- SETTINGS {vals}")
                if not acked: ssl.stdin.write(frame(4,1,0)); ssl.stdin.flush(); acked=True
        elif t==7:
            code=int.from_bytes(p[8:12],'big') if len(p)>=12 else -1
            print(f"<- GOAWAY code={code}")
        elif t==3:
            print(f"<- RST sid={sid} err={int.from_bytes(p,'big') if len(p)==4 else p.hex()}")
        elif t==0:
            print(f"<- DATA sid={sid} len={ln} {p[:120]!r}")
        else:
            print(f"<- {name} sid={sid} fl={fl:#x} len={ln}")
        if t==7: t_end=0; break
if not got: print("no frames; raw:", buf[:120].hex())
ssl.kill(); fwd.kill()
