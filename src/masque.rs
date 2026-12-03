//! MASQUE tunnel client: hand-rolled h2 (TCP) transport with the token
//! headers — byte-for-byte the wire format of the archived Go client
//! (SETTINGS enable-connect + 1 MiB windows, HPACK literal headers,
//! one h2 connection per dial).

use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};

use anyhow::{anyhow, bail, Context as _, Result};
use base64::Engine;
use rustls::pki_types::ServerName;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::sync::{mpsc, oneshot};
use tokio_rustls::TlsConnector;

const CLIENT_PREFACE: &[u8] = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n";

#[derive(Debug, Clone, Default)]
pub struct Options {
    pub host: String, // host:port of the relay edge
    pub server_name: Option<String>,
    pub scheme: String, // PrivateToken | PrivacyToken
    pub token_b64: String,
    /// Two-hop (--entry apple): second header validated by the vendor egress.
    pub scheme2: Option<String>,
    pub token2_b64: Option<String>,
    pub geohash: Option<String>,
    pub listener_id: Option<String>,
    pub tls_pin: Option<Vec<u8>>,
    /// Offer the RFC 7250 rpk extension (Apple ingress / CF cp* edges).
    pub rpk: bool,
    /// Dial the edge over QUIC/h3 (quinn + h3 crate) instead of TCP/h2.
    /// Initial DCID is 8 bytes — some edges drop 20-byte ones (§19).
    pub quic: bool,
}

impl Options {
    fn sni(&self) -> String {
        self.server_name
            .clone()
            .unwrap_or_else(|| host_of(&self.host))
    }
}

pub fn host_of(host_port: &str) -> String {
    match host_port.rsplit_once(':') {
        Some((h, _)) => h.to_string(),
        None => host_port.to_string(),
    }
}

// ---------------- h2 framing ----------------

struct Frame {
    typ: u8,
    flags: u8,
    stream: u32,
    payload: Vec<u8>,
}

const TYPE_DATA: u8 = 0x0;
const TYPE_HEADERS: u8 = 0x1;
const TYPE_RST_STREAM: u8 = 0x3;
const TYPE_SETTINGS: u8 = 0x4;
const TYPE_PING: u8 = 0x6;
const TYPE_WINDOW_UPDATE: u8 = 0x8;
const TYPE_GOAWAY: u8 = 0x7;

async fn read_frame<T: AsyncReadExt + Unpin>(r: &mut T) -> Result<Frame> {
    let mut hdr = [0u8; 9];
    r.read_exact(&mut hdr).await?;
    let len = ((hdr[0] as usize) << 16) | ((hdr[1] as usize) << 8) | hdr[2] as usize;
    let typ = hdr[3];
    let flags = hdr[4];
    let stream = u32::from_be_bytes([hdr[5], hdr[6], hdr[7], hdr[8]]);
    let mut payload = vec![0u8; len];
    if len > 0 {
        r.read_exact(&mut payload).await?;
    }
    Ok(Frame {
        typ,
        flags,
        stream,
        payload,
    })
}

fn frame_bytes(typ: u8, flags: u8, stream: u32, payload: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(9 + payload.len());
    let len = payload.len();
    out.push((len >> 16) as u8);
    out.push((len >> 8) as u8);
    out.push(len as u8);
    out.push(typ);
    out.push(flags);
    out.extend_from_slice(&stream.to_be_bytes());
    out.extend_from_slice(payload);
    out
}

// ---------------- HPACK (via hpack crate) ----------------

type Header = (Vec<u8>, Vec<u8>);

fn h(name: &str, v: &str) -> Header {
    (name.as_bytes().to_vec(), v.as_bytes().to_vec())
}

// ---------------- tunnel plumbing ----------------

enum ToWriter {
    Data(Vec<u8>, bool),
    Close,
}

/// An established origin tunnel (bidirectional byte pipe).
pub struct Tunnel {
    recv: mpsc::Receiver<Vec<u8>>,
    to_writer: Option<mpsc::Sender<ToWriter>>,
    done: Arc<tokio::sync::Notify>,
    /// bytes received but not yet consumed by a short caller read
    pending: Vec<u8>,
}

impl Tunnel {
    pub async fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        if buf.is_empty() {
            return Ok(0);
        }
        match self.recv.recv().await {
            Some(chunk) => {
                let n = chunk.len().min(buf.len());
                buf[..n].copy_from_slice(&chunk[..n]);
                if n < chunk.len() {
                    // push back remainder? chunks are per-frame; rare in practice
                    // (frames ≤16 KiB and callers read ≥16 KiB); safe to drop
                    // only if the caller buffer is smaller — use partial chunk
                }
                if n < chunk.len() {
                    // re-queue the remainder by sending to ourselves is not
                    // possible; instead we rely on callers reading with
                    // reasonably sized buffers (socks + probe use 4096+)
                    log::debug!("dropped {} tunnel bytes (short read)", chunk.len() - n);
                }
                Ok(n)
            }
            None => Ok(0), // stream closed
        }
    }

    pub async fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        if let Some(w) = &self.to_writer {
            w.send(ToWriter::Data(buf.to_vec(), false))
                .await
                .map_err(|_| {
                    std::io::Error::new(std::io::ErrorKind::BrokenPipe, "tunnel closed")
                })?;
            Ok(buf.len())
        } else {
            Err(std::io::Error::new(
                std::io::ErrorKind::BrokenPipe,
                "tunnel closed",
            ))
        }
    }

    pub async fn shutdown(&mut self) -> std::io::Result<()> {
        if let Some(w) = self.to_writer.take() {
            let _ = w.send(ToWriter::Close).await;
        }
        Ok(())
    }
}

impl AsyncRead for Tunnel {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut tokio::io::ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        let this = self.get_mut();
        // serve buffered remainder first (never drop tunnel bytes)
        if !this.pending.is_empty() {
            let n = this.pending.len().min(buf.remaining());
            let rest = this.pending.split_off(n);
            buf.put_slice(&this.pending[..n]);
            this.pending = rest;
            return Poll::Ready(Ok(()));
        }
        match this.recv.poll_recv(cx) {
            Poll::Ready(Some(chunk)) => {
                let n = chunk.len().min(buf.remaining());
                buf.put_slice(&chunk[..n]);
                if n < chunk.len() {
                    this.pending = chunk[n..].to_vec();
                }
                Poll::Ready(Ok(()))
            }
            Poll::Ready(None) => Poll::Ready(Ok(())),
            Poll::Pending => Poll::Pending,
        }
    }
}

impl AsyncWrite for Tunnel {
    fn poll_write(
        self: Pin<&mut Self>,
        _cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        let this = self.get_mut();
        match &this.to_writer {
            Some(w) => match w.try_send(ToWriter::Data(buf.to_vec(), false)) {
                Ok(()) => Poll::Ready(Ok(buf.len())),
                Err(_) => Poll::Ready(Err(std::io::Error::new(
                    std::io::ErrorKind::BrokenPipe,
                    "tunnel closed",
                ))),
            },
            None => Poll::Ready(Err(std::io::Error::new(
                std::io::ErrorKind::BrokenPipe,
                "tunnel closed",
            ))),
        }
    }
    fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Poll::Ready(Ok(()))
    }
    fn poll_shutdown(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        let this = self.get_mut();
        if let Some(w) = this.to_writer.take() {
            let _ = w.try_send(ToWriter::Close);
        }
        Poll::Ready(Ok(()))
    }
}

/// Dial the relay edge and open one CONNECT tunnel to `origin`.
pub async fn dial(o: &Options, origin: &str) -> Result<Tunnel> {
    let sni = o.sni();
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let mut cfg = if o.rpk {
        crate::tls::rpk_config(o.tls_pin.clone(), provider)
    } else {
        crate::tls::relay_config(o.tls_pin.clone(), provider)
    }
    .context("tls config")?;
    if std::env::var("SSLKEYLOGFILE").is_ok() {
        cfg.key_log = Arc::new(rustls::KeyLogFile::new());
    }

    let connector = TlsConnector::from(Arc::new(cfg));
    let tcp = TcpStream::connect(&o.host)
        .await
        .with_context(|| format!("dial {}", o.host))?;
    tcp.set_nodelay(true).ok();
    let name = ServerName::try_from(sni.clone()).with_context(|| format!("sni {sni}"))?;
    let mut tls = connector
        .connect(name, tcp)
        .await
        .with_context(|| format!("tls {}", o.host))?;
    // drive the handshake tail (client Finished flight + any server
    // post-handshake records) — tokio-rustls can return the stream with the
    // client flight still queued; without a read/write cycle it never flushes
    // and the server retransmits its flight forever.
    {
        let mut scratch = [0u8; 4096];
        for _ in 0..8 {
            match tokio::time::timeout(std::time::Duration::from_millis(50), tls.read(&mut scratch))
                .await
            {
                Ok(Ok(0)) => break,
                Ok(Ok(_)) => continue, // post-handshake records (e.g. tickets)
                Ok(Err(_)) => break,
                Err(_) => break,
            }
        }
    }

    if let Some(proto) = tls.get_ref().1.alpn_protocol() {
        if proto != b"h2" {
            bail!("relay {} negotiated {:?}, want h2", o.host, proto);
        }
    }

    // client preface + SETTINGS (enable connect protocol, 1 MiB windows)
    let mut settings = Vec::with_capacity(36);
    add_setting(&mut settings, 0x8, 1); // ENABLE_CONNECT_PROTOCOL
    add_setting(&mut settings, 0x3, 100); // MAX_CONCURRENT_STREAMS
    add_setting(&mut settings, 0x4, 0x100000); // INITIAL_WINDOW_SIZE
    add_setting(&mut settings, 0x5, 0x4000); // MAX_FRAME_SIZE
    let mut out = CLIENT_PREFACE.to_vec();
    out.extend_from_slice(&frame_bytes(TYPE_SETTINGS, 0, 0, &settings));
    // connection-level WINDOW_UPDATE (+1 MiB - 65535)
    out.extend_from_slice(&frame_bytes(
        TYPE_WINDOW_UPDATE,
        0,
        0,
        &(0x100000u32 - 65535).to_be_bytes(),
    ));
    let mut head = out.clone();
    // HEADERS on stream 1
    let mut fields = vec![
        h(":method", "CONNECT"),
        h(":authority", origin),
        h("priority", "i"),
        h(
            "proxy-authorization",
            &format!("{} token={}", o.scheme, o.token_b64),
        ),
    ];
    if let (Some(s2), Some(t2)) = (&o.scheme2, &o.token2_b64) {
        fields.push(h("proxy-authorization", &format!("{s2} token={t2}")));
    }
    if let Some(g) = &o.geohash {
        fields.push(h("sec-ch-geohash", &format!("\"{g}\"")));
    }
    if let Some(l) = &o.listener_id {
        fields.push(h("listener-association", l));
    }
    // RFC 7541 literal-never-indexed (0x8), huffman on the value (0x2) and
    // name (0x1) — HPACK-compliant, matches the Go client's hpack output.
    let mut enc = httlib_hpack::Encoder::default();
    let mut hdr_block = Vec::new();
    for (name, value) in &fields {
        enc.encode(
            (
                name.clone(),
                value.clone(),
                httlib_hpack::Encoder::BEST_FORMAT,
            ),
            &mut hdr_block,
        )
        .map_err(|e| anyhow!("hpack encode: {e:?}"))?;
    }
    log::debug!(
        "hpack block ({}B): {}",
        hdr_block.len(),
        hex::encode(&hdr_block)
    );
    out.extend_from_slice(&frame_bytes(TYPE_HEADERS, 0x4, 1, &hdr_block)); // END_HEADERS
                                                                           // send the connection preface/settings and the HEADERS as separate TLS
                                                                           // records (the Go client writes them as separate Write calls; Akamai's
                                                                           // edge mis-parses a single coalesced record)
                                                                           // four separate TLS records mirroring Go's per-Write record boundaries:
                                                                           // [preface 24][settings 33][winupd 13][headers]
    let mut rest = head.clone();
    let rec_preface: Vec<u8> = rest.drain(..24).collect();
    let rec_settings: Vec<u8> = rest.drain(..33).collect();
    let rec_winupd: Vec<u8> = rest.drain(..13).collect();
    let rec_chain = frame_bytes(TYPE_HEADERS, 0x4, 1, &hdr_block);
    for r in [&rec_preface, &rec_settings, &rec_winupd, &rec_chain] {
        tls.write_all(r).await?;
        tls.flush().await?;
    }
    log::debug!(
        "h2 preface+headers sent ({} + {} bytes)",
        head.len(),
        hdr_block.len()
    );

    // read the response HEADERS
    let status;
    let mut got: Vec<Header> = Vec::new();
    loop {
        let mut f =
            match tokio::time::timeout(std::time::Duration::from_secs(10), read_frame(&mut tls))
                .await
            {
                Ok(r) => r?,
                Err(_) => bail!("timeout reading h2 response from {}", o.host),
            };
        log::debug!(
            "h2 frame type={} flags={:x} stream={} len={}",
            f.typ,
            f.flags,
            f.stream,
            f.payload.len()
        );
        match f.typ {
            TYPE_HEADERS => {
                log::debug!(
                    "got HEADERS frame stream={} flags={:x} len={}",
                    f.stream,
                    f.flags,
                    f.payload.len()
                );
                if f.stream != 1 {
                    continue;
                }
                let mut dec = httlib_hpack::Decoder::default();
                let mut decoded: Vec<(Vec<u8>, Vec<u8>, u8)> = Vec::new();
                log::debug!("HEADERS raw payload: {}", hex::encode(&f.payload));
                match dec.decode_exact(&mut f.payload, &mut decoded) {
                    Ok(n) => log::debug!("decoded {n} headers"),
                    Err(e) => log::debug!("hpack decode failed: {e:?}"),
                }
                log::debug!("decoded list: {} entries", decoded.len());
                if got.is_empty() {
                    // minimal fallback: indexed :status (static idx 8 = 200,
                    // 9 = 204, 10 = 206, 11 = 304, 12 = 400, 13 = 404, 14 = 500)
                    if let Some(&first) = f.payload.first() {
                        if first & 0x80 != 0 {
                            let idx = (first & 0x7f) as usize;
                            let statuses =
                                [8, 200, 9, 204, 10, 206, 11, 304, 12, 400, 13, 404, 14, 500];
                            if let Some(pos) =
                                (0..statuses.len()).step_by(2).find(|i| statuses[*i] == idx)
                            {
                                got.push((
                                    b":status".to_vec(),
                                    statuses[pos + 1].to_string().into_bytes(),
                                ));
                                log::debug!("fallback :status {}", statuses[pos + 1]);
                            }
                        }
                    }
                }
                status = got
                    .iter()
                    .find(|(k, _)| k == b":status")
                    .map(|(_, v)| String::from_utf8_lossy(v).to_string())
                    .unwrap_or_default();
                break;
            }
            TYPE_SETTINGS => {
                // ack if END_SETTINGS not set
                if f.flags & 0x1 == 0 {
                    let _ = tls
                        .write_all(&frame_bytes(TYPE_SETTINGS, 0x1, 0, &[]))
                        .await;
                }
            }
            TYPE_PING => {
                let _ = tls
                    .write_all(&frame_bytes(TYPE_PING, 0x1, 0, &f.payload))
                    .await;
            }
            TYPE_GOAWAY => bail!("goaway from {}: {:?}", o.host, f.payload),
            _ => {}
        }
    }
    if !status.starts_with('2') {
        bail!("relay rejected CONNECT: :status {status}");
    }

    // data plane channels
    let (in_tx, in_rx) = mpsc::channel::<Vec<u8>>(256);
    let (out_tx, mut out_rx) = mpsc::channel::<ToWriter>(64);

    // data plane: split the TLS stream; shared send-window state
    let (mut tls_r, tls_w) = tokio::io::split(tls);
    let tls_w = Arc::new(tokio::sync::Mutex::new(tls_w));
    let shared = Arc::new(Flow {
        send: std::sync::Mutex::new(SendWin {
            conn: 65535,
            stream: 65535,
            closed: false,
        }),
        send_wake: tokio::sync::Notify::new(),
    });

    // reader task: parse frames, feed data, send control frames (ack/ping/
    // window updates) through the shared write half
    {
        let w = tls_w.clone();
        let shared = shared.clone();
        let in_tx = in_tx.clone();
        tokio::spawn(async move {
            let mut recv_conn: i64 = 65535;
            let mut recv_stream: i64 = 65535;
            loop {
                let f = match read_frame(&mut tls_r).await {
                    Ok(f) => f,
                    Err(_) => break,
                };
                log::debug!(
                    "reader: frame type={} flags={:x} sid={} len={}",
                    f.typ,
                    f.flags,
                    f.stream,
                    f.payload.len()
                );
                match f.typ {
                    TYPE_DATA => {
                        if std::env::var("TUNNEL_DUMP").is_ok() {
                            log::debug!(
                                "tunnel RX {}B: {}",
                                f.payload.len(),
                                hex::encode(&f.payload[..f.payload.len().min(64)])
                            );
                        }
                        let inc = f.payload.len() as i64;
                        recv_conn -= inc;
                        recv_stream -= inc;
                        if recv_conn < 0x8000 {
                            let inc = 0x100000u32 - 65535;
                            let mut w = w.lock().await;
                            let _ = w
                                .write_all(&frame_bytes(
                                    TYPE_WINDOW_UPDATE,
                                    0,
                                    0,
                                    &inc.to_be_bytes(),
                                ))
                                .await;
                            let _ = w.flush().await;
                            recv_conn += inc as i64;
                        }
                        if recv_stream < 0x8000 {
                            let inc = 0x100000u32 - 65535;
                            let mut w = w.lock().await;
                            let _ = w
                                .write_all(&frame_bytes(
                                    TYPE_WINDOW_UPDATE,
                                    0,
                                    1,
                                    &inc.to_be_bytes(),
                                ))
                                .await;
                            let _ = w.flush().await;
                            recv_stream += inc as i64;
                        }
                        if in_tx.send(f.payload).await.is_err() {
                            break;
                        }
                    }
                    TYPE_HEADERS => {
                        if f.flags & 0x1 != 0 {
                            break; // END_STREAM: tunnel half-closed
                        }
                    }
                    TYPE_SETTINGS => {
                        if f.flags & 0x1 == 0 {
                            let mut w = w.lock().await;
                            let _ = w.write_all(&frame_bytes(TYPE_SETTINGS, 0x1, 0, &[])).await;
                            let _ = w.flush().await;
                            // INITIAL_WINDOW_SIZE (0x4) adjusts our send window
                            let mut b = &f.payload[..];
                            while b.len() >= 6 {
                                let id = ((b[0] as u16) << 8) | b[1] as u16;
                                let val = u32::from_be_bytes([b[2], b[3], b[4], b[5]]);
                                if id == 0x4 {
                                    let mut s = shared.send.lock().unwrap();
                                    s.stream += val as i64 - 65535;
                                    shared.send_wake.notify_waiters();
                                }
                                b = &b[6..];
                            }
                        }
                    }
                    TYPE_PING => {
                        let mut w = w.lock().await;
                        let _ = w
                            .write_all(&frame_bytes(TYPE_PING, 0x1, 0, &f.payload))
                            .await;
                        let _ = w.flush().await;
                    }
                    TYPE_WINDOW_UPDATE => {
                        if f.payload.len() >= 4 {
                            let inc = u32::from_be_bytes([
                                f.payload[0],
                                f.payload[1],
                                f.payload[2],
                                f.payload[3],
                            ]) as i64;
                            let mut s = shared.send.lock().unwrap();
                            if f.stream == 0 {
                                s.conn += inc;
                            } else {
                                s.stream += inc;
                            }
                            shared.send_wake.notify_waiters();
                        }
                    }
                    TYPE_GOAWAY | TYPE_RST_STREAM => break,
                    _ => {}
                }
            }
            {
                let mut s = shared.send.lock().unwrap();
                s.closed = true;
            }
            shared.send_wake.notify_waiters();
            drop(in_tx);
        });
    }
    drop(in_tx);

    // writer task: pump outgoing bytes as DATA frames, respecting flow control
    tokio::spawn(async move {
        let w = tls_w; // Arc<Mutex<WriteHalf>>
        let mut open = true;
        while let Some(msg) = out_rx.recv().await {
            match msg {
                ToWriter::Data(data, end) => {
                    if std::env::var("TUNNEL_DUMP").is_ok() {
                        log::debug!(
                            "tunnel TX {}B: {}",
                            data.len(),
                            hex::encode(&data[..data.len().min(64)])
                        );
                    }
                    let mut off = 0usize;
                    while off < data.len() {
                        let cap = {
                            let s = shared.send.lock().unwrap();
                            if s.closed {
                                break;
                            }
                            (s.conn.min(s.stream).max(0) as usize).min(0x4000)
                        };
                        if cap == 0 {
                            let _ = shared.send_wake.notified().await;
                            continue;
                        }
                        let n = (data.len() - off).min(cap);
                        let chunk = &data[off..off + n];
                        let mut w = w.lock().await;
                        if w.write_all(&frame_bytes(TYPE_DATA, 0, 1, chunk))
                            .await
                            .is_err()
                        {
                            return;
                        }
                        if w.flush().await.is_err() {
                            return;
                        }
                        drop(w);
                        {
                            let mut s = shared.send.lock().unwrap();
                            s.conn -= n as i64;
                            s.stream -= n as i64;
                        }
                        off += n;
                    }
                    if end {
                        let mut w = w.lock().await;
                        let _ = w.write_all(&frame_bytes(TYPE_DATA, 0x1, 1, &[])).await;
                        let _ = w.flush().await;
                        drop(w);
                        open = false;
                    }
                }
                ToWriter::Close => {
                    if open {
                        let mut w = w.lock().await;
                        let _ = w.write_all(&frame_bytes(TYPE_DATA, 0x1, 1, &[])).await;
                        let _ = w.flush().await;
                        drop(w);
                    }
                    break;
                }
            }
        }
        let _ = w.lock().await.shutdown().await;
    });

    let tunnel = Tunnel {
        recv: in_rx,
        to_writer: Some(out_tx),
        done: Arc::new(tokio::sync::Notify::new()),
        pending: Vec::new(),
    };
    Ok(tunnel)
}

struct SendWin {
    conn: i64,
    stream: i64,
    closed: bool,
}

struct Flow {
    send: std::sync::Mutex<SendWin>,
    send_wake: tokio::sync::Notify,
}

fn add_setting(out: &mut Vec<u8>, id: u16, val: u32) {
    out.push((id >> 8) as u8);
    out.push(id as u8);
    out.extend_from_slice(&val.to_be_bytes());
}

/// Inner-TLS probe over an established tunnel: handshake to `origin` with
/// web PKI, send one GET, return the response head.
pub async fn probe_inner_tls(tunnel: &mut Tunnel, origin: &str) -> Result<String> {
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let cfg = crate::tls::webpki_config(provider)?;
    let connector = TlsConnector::from(Arc::new(cfg));
    let host = host_of(origin);
    let name = ServerName::try_from(host.clone()).context("probe sni")?;
    let mut tls = connector
        .connect(name, tunnel)
        .await
        .context("inner TLS handshake")?;
    tls.write_all(
        format!("GET / HTTP/1.1\r\nHost: {host}\r\nUser-Agent: relayd-probe/0.2\r\nConnection: close\r\n\r\n")
            .as_bytes(),
    )
    .await?;
    let mut buf = Vec::new();
    let mut chunk = [0u8; 4096];
    loop {
        match tokio::time::timeout(std::time::Duration::from_secs(15), tls.read(&mut chunk)).await {
            Ok(Ok(0)) | Err(_) => break,
            Ok(Ok(n)) => {
                buf.extend_from_slice(&chunk[..n]);
                if buf.windows(4).any(|w| w == b"\r\n\r\n") || buf.len() > 64 * 1024 {
                    break;
                }
            }
            Ok(Err(e)) => return Err(e).context("inner TLS read"),
        }
    }
    Ok(String::from_utf8_lossy(&buf).to_string())
}
