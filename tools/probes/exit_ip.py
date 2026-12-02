#!/usr/bin/env python3
"""exit_ip.py — dial a relay edge as EGRESS and print the exit IP seen by the origin.

usage: exit_ip.py <edge-host:port> <sni> <token-file> <scheme> <origin:port> [--rpk]

Single-hop: h2 CONNECT <origin> with proxy-authorization; for a :80 origin we
send a plain HTTP GET through the tunnel and print the response (exit IP).
Transport: openssl s_client (add --rpk for RFC 7250 RPK edges like the
Apple-operated relays).
"""
import base64, select, subprocess, sys, time
from h2.connection import H2Connection
from h2.events import ResponseReceived, DataReceived, StreamEnded, StreamReset

edge, sni, tokfile, scheme, origin = sys.argv[1:6]
rpk = '--rpk' in sys.argv
tok = open(tokfile).read().strip()

cmd = ["openssl", "s_client", "-quiet", "-connect", edge, "-servername", sni, "-alpn", "h2"]
if rpk:
    cmd.append("-enable_server_rpk")
sc = subprocess.Popen(cmd, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL)

h2c = H2Connection(); h2c.initiate_connection()
sc.stdin.write(h2c.data_to_send()); sc.stdin.flush()

h = [(':method', 'CONNECT'), (':authority', origin), ('priority', 'i'),
     ('proxy-authorization', f'{scheme} token={tok}')]
if len(sys.argv) > 6 and sys.argv[6] != '--rpk':
    h.append(('sec-ch-geohash', f'"{sys.argv[6]}"'))
h2c.send_headers(stream_id=1, headers=h, end_stream=False)
sc.stdin.write(h2c.data_to_send()); sc.stdin.flush()

host = origin.rsplit(':', 1)[0]
req = f"GET / HTTP/1.1\r\nHost: {host}\r\nUser-Agent: relayd-exit-test/0.1\r\nConnection: close\r\n\r\n".encode()

established = False; got = b''; t0 = time.time(); sent_get = False
while time.time() - t0 < 25:
    r, _, _ = select.select([sc.stdout], [], [], 0.5)
    if not r:
        if established and not sent_get:
            h2c.send_data(1, req, end_stream=False)
            sc.stdin.write(h2c.data_to_send()); sc.stdin.flush()
            sent_get = True
        continue
    d = sc.stdout.read1(65536)
    if not d:
        print("EOF"); break
    for ev in h2c.receive_data(d):
        if isinstance(ev, ResponseReceived):
            hd = dict(ev.headers)
            print(":status", hd.get(b':status', b'').decode(),
                  "proxy-status", hd.get(b'proxy-status', b'').decode(), flush=True)
            if hd.get(b':status') == b'200' and ev.stream_id == 1:
                established = True
        elif isinstance(ev, DataReceived):
            if ev.data:
                got += ev.data
                if b'\r\n\r\n' in got or len(got) > 4096:
                    print("---- response ----")
                    print(got.decode(errors='replace')[:800])
                    sys.exit(0)
        elif isinstance(ev, StreamReset):
            print("stream reset", ev.error_code); sys.exit(1)
print("no response; tail:", got[:200])
