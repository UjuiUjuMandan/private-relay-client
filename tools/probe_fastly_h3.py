#!/Users/v/venv/bin/python
"""Probe h3 CONNECT variants against the Fastly single-hop edge."""
import asyncio, json, ssl, sys
from typing import Optional
from aioquic.asyncio.client import connect
from aioquic.quic.configuration import QuicConfiguration
from aioquic.quic.events import QuicEvent
from aioquic.h3.connection import H3_ALPN, H3Connection
from aioquic.h3.events import HeadersReceived, DataReceived, H3Event

blob = None
b = json.load(open('/Users/v/git/private-relay-client/tokens/bundle.json'))
for s in b['stores']:
    if s['acct'] == 'Fastly_OHTTP_Relay':
        blob = s['tokens'][0]['blobs'][0]
        break
CF = None
for s in b['stores']:
    if s['acct'] == 'CloudFlare':
        CF = s['tokens'][0]['blobs'][0]
        break

HOST, PORT = 'apple-relay.fastly-edge.com', 443
SNI = 'apple-relay.fastly-edge.com'
ORIGIN = 'example.com:443'

def h(conn, variant, extra_auth=None, extra=()):
    auth = extra_auth or 'PrivateToken token=' + blob
    return [
        (b':method', b'CONNECT'),
        (b':authority', ORIGIN.encode()),
        (b'priority', b'i'),
        (b'proxy-authorization', auth.encode()),
    ] + list(extra)

VARIANTS = {
    'plain':       h(None, 'plain'),
    'capsule':     h(None, 'capsule', extra=[(b'capsule-protocol', b'?1')]),
    'pqfwd':       h(None, 'pqfwd', extra=[(b'proxy-quic-forwarding', b'1')]),
    'geohash':     h(None, 'geohash', extra=[(b'sec-ch-geohash', b'"wx4f"')]),
    'all':         h(None, 'all', extra=[(b'capsule-protocol', b'?1'), (b'proxy-quic-forwarding', b'1'), (b'sec-ch-geohash', b'"wx4f"')]),
    'privacytok':  h(None, 'privacytok', extra_auth='PrivacyToken token=' + blob),
    'cf-token':    h(None, 'cf-token', extra_auth='PrivacyToken token=' + CF) if CF else None,
}

from aioquic.asyncio.protocol import QuicConnectionProtocol

class H3Client(QuicConnectionProtocol):
    def __init__(self, *a, promise=None, **kw):
        super().__init__(*a, **kw)
        self.h3 = H3Connection(self._quic)
        self.promise = promise
        self.answered = False

    def quic_event_received(self, event: QuicEvent):
        for ev in (self.h3.handle_event(event) or []):
            if isinstance(ev, HeadersReceived) and not self.answered:
                self.answered = True
                self.promise.set_result([(k.decode(errors='replace'), v.decode(errors='replace')) for k, v in ev.headers])
            elif isinstance(ev, DataReceived):
                self.promise.set_result(('data', ev.data[:150]))

    def connection_lost(self, exc):
        if self.promise and not self.promise.done():
            self.promise.set_exception(exc or ConnectionError('closed'))

async def probe(name, hdrs):
    cfg = QuicConfiguration(is_client=True, alpn_protocols=H3_ALPN)
    cfg.server_name = SNI
    promise = asyncio.get_running_loop().create_future()
    async with connect(HOST, PORT, configuration=cfg,
                       create_protocol=lambda *a, **kw: H3Client(*a, promise=promise, **kw),
                       wait_connected=True) as client:
        proto = client
        sid = proto._quic.get_next_available_stream_id()
        proto.h3.send_headers(sid, hdrs)
        proto.transmit()
        for _ in range(80):
            await asyncio.sleep(0.05)
            qe, proto._quic._events = proto._quic._events, []
            for ev in qe:
                for he in (proto.h3.handle_event(ev) or []):
                    if isinstance(he, HeadersReceived) and not promise.done():
                        promise.set_result([(k.decode(errors='replace'), v.decode(errors='replace')) for k, v in he.headers])
                    elif isinstance(he, DataReceived) and not promise.done():
                        promise.set_result(('data', he.data[:150]))
            if promise.done():
                break
        return await promise if promise.done() else ('timeout', None)

async def main():
    for name, hdrs in VARIANTS.items():
        if hdrs is None: continue
        try:
            r = await asyncio.wait_for(probe(name, hdrs), 15)
            print(f'{name:11s} -> {r}')
        except Exception as e:
            print(f'{name:11s} ERR {type(e).__name__} {str(e)[:100]}')

asyncio.run(main())
