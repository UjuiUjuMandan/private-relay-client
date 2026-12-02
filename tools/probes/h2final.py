import subprocess, time, select, sys, os
from h2.connection import H2Connection
from h2.events import ResponseReceived, DataReceived, StreamEnded, StreamReset

T=open('/tmp/fresh_fastly_token').read().strip()
SC=open('/tmp/clienthello.bin','rb').read() if os.path.exists('/tmp/clienthello.bin') else None
HOST="167.82.123.177"; SN="us-pst.exp.fastly-masque.net"
AUTH=sys.argv[1] if len(sys.argv)>1 else "example.com:443"
GH="wx4f"

sc=subprocess.Popen(["openssl","s_client","-quiet","-connect",f"{HOST}:2495","-servername",SN,"-alpn","h2"],stdin=subprocess.PIPE,stdout=subprocess.PIPE,stderr=subprocess.DEVNULL)
h2c=H2Connection(); h2c.initiate_connection()
sc.stdin.write(h2c.data_to_send()); sc.stdin.flush()
hdrs=[(':method','CONNECT'),(':authority',AUTH),('priority','i'),
      ('proxy-authorization', f'PrivateToken token={T}')]
if GH: hdrs.append(('sec-ch-geohash', f'"{GH}"'))
h2c.send_headers(stream_id=1, headers=hdrs, end_stream=False)
sc.stdin.write(h2c.data_to_send()); sc.stdin.flush()
print("CONNECT",AUTH,"| PrivateToken Fastly-PAT | gh=",GH or "-", flush=True)

t0=time.time(); sent=False
while time.time()-t0<30:
    r,_,_=select.select([sc.stdout],[],[],0.5)
    if not r: continue
    d=sc.stdout.read1(65536)
    if not d: print("EOF"); break
    for ev in h2c.receive_data(d):
        if isinstance(ev, ResponseReceived):
            hd=dict(ev.headers)
            print("HEADERS", {k.decode():v.decode()[:60] for k,v in ev.headers}, flush=True)
            if hd.get(b':status')==b'200' and not sent:
                if SC is None:
                    # real ClientHello for target: use openssl s_client to generate? simpler: known-good CH from scapy? use python ssl? -> craft via openssl
                    SC=bytes.fromhex("16030100ee010000ea030320")  # placeholder replaced below
                h2c.send_data(1, SC, end_stream=False)
                out=h2c.data_to_send()
                if out: sc.stdin.write(out); sc.stdin.flush()
                sent=True; print(">>> ClientHello", len(SC), "bytes into tunnel", flush=True)
        elif isinstance(ev, DataReceived):
            if ev.data: print("DATA", ev.data[:64].hex(), flush=True)
            if ev.data and ev.data[0]==0x16:
                print("*** SERVERHELLO THROUGH RELAY — FULL ROUND TRIP ***", flush=True)
        elif isinstance(ev, StreamEnded): print("stream ended", flush=True)
        elif isinstance(ev, StreamReset): print("RESET", ev.error_code, flush=True)
    out=h2c.data_to_send()
    if out: sc.stdin.write(out); sc.stdin.flush()
sc.kill()
