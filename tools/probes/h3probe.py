import asyncio, ssl, time, sys
from aioquic.asyncio import QuicConnectionProtocol, connect
from aioquic.quic.configuration import QuicConfiguration
from aioquic.quic.events import ConnectionTerminated
from aioquic.h3.connection import H3_ALPN, H3Connection
from aioquic.h3.events import HeadersReceived, DataReceived

HOST="167.82.123.177"; PORT=2495; SN="us-pst.exp.fastly-masque.net"
T=open('/tmp/fresh_fastly_token').read().strip()
AUTH=os_target = "example.com:443"
GH="wx4f"

class H3Client(QuicConnectionProtocol):
    def __init__(self, *a, **kw):
        super().__init__(*a, **kw)
        self._http = H3Connection(self._quic)
        self.done = False
    async def run(self):
        sid = self._quic.get_next_available_stream_id()
        hdrs = [(b":method", b"CONNECT"),
                (b":authority", AUTH.encode()),
                (b"proxy-authorization", f"PrivateToken token={T}".encode()),
                (b"sec-ch-geohash", GH.encode())]
        self._http.send_headers(stream_id=sid, headers=hdrs, end_stream=False)
        self.transmit()
        print("CONNECT headers sent", flush=True)
        t0=time.time()
        while not self.done and time.time()-t0 < 30:
            await asyncio.sleep(0.1)

async def main():
    cfg = QuicConfiguration(is_client=True, alpn_protocols=H3_ALPN, server_name=SN)
    ctx = ssl.create_default_context()
    async with connect(HOST, PORT, configuration=cfg, create_protocol=H3Client,
                       wait_connected=True) as client:
        print("QUIC connected", flush=True)
        # wire h3 events
        orig = client.quic_event_received if hasattr(client,'quic_event_received') else None
        # aioquic QuicConnectionProtocol handles h3 via _http only if subclass processes events;
        # intercept handle_event manually:
        import aioquic.asyncio
        client._http = client._http  # exists
        ev_hook = client
        # monkeypatch quic_event_received to feed h3
        old = client.quic_event_received
        def patched(event):
            for h3e in client._http.handle_event(event):
                if isinstance(h3e, HeadersReceived):
                    print("HEADERS", h3e.headers, flush=True)
                elif isinstance(h3e, DataReceived):
                    print("DATA", h3e.data[:120].hex() if h3e.data else "(empty)", "eos=", h3e.stream_ended, flush=True)
            old(event)
        client.quic_event_received = patched
        # send CONNECT after connection up
        sid = client._quic.get_next_available_stream_id()
        client._http.send_headers(stream_id=sid, headers=[
            (b":method", b"CONNECT"),
            (b":authority", AUTH.encode()),
            (b"proxy-authorization", f"PrivateToken token={T}".encode()),
            (b"sec-ch-geohash", GH.encode())], end_stream=False)
        client.transmit()
        print("CONNECT sent", flush=True)
        await asyncio.sleep(25)

asyncio.run(main())
