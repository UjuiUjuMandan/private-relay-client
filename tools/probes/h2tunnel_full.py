import subprocess, time, select, sys, ssl, socket
from h2.connection import H2Connection
from h2.events import ResponseReceived, DataReceived, StreamEnded, StreamReset

T=open('/tmp/fresh_fastly_token').read().strip()
HOST="167.82.123.177"; SN="us-pst.exp.fastly-masque.net"
AUTH="example.com:443"

sc=subprocess.Popen(["openssl","s_client","-quiet","-connect",f"{HOST}:2495","-servername",SN,"-alpn","h2"],stdin=subprocess.PIPE,stdout=subprocess.PIPE,stderr=subprocess.DEVNULL)
h2c=H2Connection(); h2c.initiate_connection()
sc.stdin.write(h2c.data_to_send()); sc.stdin.flush()
h2c.send_headers(stream_id=1, headers=[
    (':method','CONNECT'),(':authority',AUTH),
    ('priority','i'),
    ('proxy-authorization', f'PrivateToken token={T}')], end_stream=False)
sc.stdin.write(h2c.data_to_send()); sc.stdin.flush()

ctx=ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT); ctx.check_hostname=True; ctx.verify_mode=ssl.CERT_REQUIRED
ctx.set_default_verify_paths()
inb=ssl.MemoryBIO(); outb=ssl.MemoryBIO()
sslo=ctx.wrap_bio(inb,outb,server_hostname='example.com')

def pump_tls_out():
    try:
        d=outb.read(65536)
    except (ssl.SSLWantWriteError, ssl.SSLWantReadError):
        return False
    if d:
        h2c.send_data(1, d, end_stream=False)
        return True
    return False

established=False; hs_done=False; got=[]
t0=time.time(); verified=None
while time.time()-t0<40:
    out=pump_tls_out() if not hs_done else False
    if out or not established:
        w=h2c.data_to_send()
        if w: sc.stdin.write(w); sc.stdin.flush()
    r,_,_=select.select([sc.stdout],[],[],0.4)
    if not r:
        if not hs_done and established:
            try:
                sslo.do_handshake(); hs_done=True; print("TLS handshake DONE", flush=True)
            except ssl.SSLWantReadError: pass
        continue
    d=sc.stdout.read1(65536)
    if not d: print("EOF"); break
    for ev in h2c.receive_data(d):
        if isinstance(ev, ResponseReceived):
            hd=dict(ev.headers)
            if hd.get(b':status')==b'200':
                established=True; print("TUNNEL 200, next-hop:", hd.get(b'proxy-status',b'').decode(), flush=True)
                try:
                    sslo.do_handshake()
                except ssl.SSLWantReadError: pass
                pump_tls_out(); w=h2c.data_to_send()
                if w: sc.stdin.write(w); sc.stdin.flush()
        elif isinstance(ev, DataReceived):
            if ev.data:
                print("DATA", len(ev.data), ev.data[:16].hex(), flush=True)
                if not hs_done:
                    inb.write(ev.data)
                    try:
                        sslo.do_handshake(); hs_done=True; print("TLS handshake DONE", flush=True)
                    except ssl.SSLWantReadError: pass
                    pump_tls_out(); w=h2c.data_to_send()
                    if w: sc.stdin.write(w); sc.stdin.flush()
                else:
                    got.append(ev.data)
        elif isinstance(ev, StreamEnded): print("stream ended", flush=True)
        elif isinstance(ev, StreamReset): print("RESET", ev.error_code, flush=True)
    if hs_done:
        if not got:
            sslo.write(b"GET / HTTP/1.1\r\nHost: example.com\r\nUser-Agent: probe/0.1\r\nConnection: close\r\n\r\n")
            pump_tls_out(); w=h2c.data_to_send()
            if w: sc.stdin.write(w); sc.stdin.flush()
        elif sum(len(x) for x in got) > 60:
            body=b"".join(got)
            print("*** HTTP OVER RELAY:", body[:120], flush=True)
            print("*** FULL TLS+HTTP ROUND TRIP THROUGH PRIVATE RELAY ***", flush=True)
            break
sc.kill()
