import subprocess, time, select, sys
from h2.connection import H2Connection
from h2.events import ResponseReceived, DataReceived, StreamEnded, StreamReset

T=open('/tmp/fresh_fastly_token').read().strip()
sc=subprocess.Popen(["openssl","s_client","-quiet","-connect","167.82.123.177:2495","-servername","us-pst.exp.fastly-masque.net","-alpn","h2"],stdin=subprocess.PIPE,stdout=subprocess.PIPE,stderr=subprocess.DEVNULL)

h2c=H2Connection()
h2c.initiate_connection()
sc.stdin.write(h2c.data_to_send()); sc.stdin.flush()
h2c.send_headers(stream_id=1, headers=[
    (':method','CONNECT'),(':authority','example.com:80'),
    ('proxy-authorization', f'PrivateToken token={T}')], end_stream=False)
sc.stdin.write(h2c.data_to_send()); sc.stdin.flush()
print("CONNECT sent", flush=True)

t0=time.time(); sent_get=False; done=False
while time.time()-t0<40 and not done:
    r,_,_=select.select([sc.stdout],[],[],0.5)
    if not r: continue
    d=sc.stdout.read1(65536)
    if not d: print("EOF"); break
    for ev in h2c.receive_data(d):
        if isinstance(ev, ResponseReceived):
            print("HEADERS", dict(ev.headers), flush=True)
            if dict(ev.headers).get(':status')=='200' and not sent_get:
                h2c.send_data(1, b"GET / HTTP/1.1\r\nHost: example.com\r\nConnection: close\r\n\r\n", end_stream=True)
                out=h2c.data_to_send()
                if out: sc.stdin.write(out); sc.stdin.flush()
                sent_get=True; print(">>> GET sent into tunnel", flush=True)
        elif isinstance(ev, DataReceived):
            print("DATA:", ev.data[:200], flush=True)
            if b"200 OK" in ev.data or b"Example Domain" in ev.data:
                print("*** FULL ROUND TRIP THROUGH PRIVATE RELAY ***"); done=True
        elif isinstance(ev, StreamEnded): print("stream ended"); done=True
        elif isinstance(ev, StreamReset): print("RESET", ev.error_code); done=True
    out=h2c.data_to_send()
    if out: sc.stdin.write(out); sc.stdin.flush()
sc.kill()
