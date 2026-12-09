//! Minimal SOCKS5 front-end (CONNECT + UDP ASSOCIATE), mirroring the archived
//! Go handler: every client connection becomes one CONNECT tunnel through the
//! relay; UDP datagrams ride a CONNECT stream per destination.

use std::collections::HashMap;
use std::sync::{Arc, Mutex};

use anyhow::{bail, Context, Result};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream, UdpSocket};
use tokio::sync::Mutex as AsyncMutex;

use crate::{masque, recovery};

pub enum Pool {
    Bundle(Vec<masque::Options>),
    Keychain(recovery::KeychainPool),
}

impl Pool {
    pub async fn dial(&mut self, origin: &str, verbose: bool) -> Result<masque::Tunnel> {
        match self {
            Self::Bundle(edges) => recovery::dial_edges(edges, origin, verbose, false).await,
            Self::Keychain(pool) => pool.dial(origin, verbose).await,
        }
    }
}

#[derive(Clone)]
pub struct Handler {
    pub verbose: bool,
    pub pool: Arc<AsyncMutex<Pool>>,
}

fn reply_ok() -> [u8; 10] {
    // VER REP RSV ATYP IPv4 0.0.0.0:0 — client binds to our reply anyway
    [0x05, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0]
}

fn reply_err(code: u8) -> [u8; 10] {
    [0x05, code, 0x00, 0x01, 0, 0, 0, 0, 0, 0]
}

/// Read a SOCKS5 address (ATYP + host + port).
async fn read_addr(r: &mut TcpStream) -> Result<(String, u16)> {
    let mut atyp = [0u8; 1];
    r.read_exact(&mut atyp).await?;
    match atyp[0] {
        0x01 => {
            let mut ip = [0u8; 4];
            r.read_exact(&mut ip).await?;
            let mut port = [0u8; 2];
            r.read_exact(&mut port).await?;
            Ok((
                std::net::Ipv4Addr::from(ip).to_string(),
                u16::from_be_bytes(port),
            ))
        }
        0x03 => {
            let mut l = [0u8; 1];
            r.read_exact(&mut l).await?;
            let mut d = vec![0u8; l[0] as usize];
            r.read_exact(&mut d).await?;
            let mut port = [0u8; 2];
            r.read_exact(&mut port).await?;
            Ok((
                String::from_utf8_lossy(&d).to_string(),
                u16::from_be_bytes(port),
            ))
        }
        0x04 => {
            let mut ip = [0u8; 16];
            r.read_exact(&mut ip).await?;
            let mut port = [0u8; 2];
            r.read_exact(&mut port).await?;
            Ok((
                std::net::Ipv6Addr::from(ip).to_string(),
                u16::from_be_bytes(port),
            ))
        }
        other => bail!("bad atyp {other}"),
    }
}

pub async fn serve_tcp(listener: TcpListener, h: Handler) {
    loop {
        let (stream, _peer) = match listener.accept().await {
            Ok(x) => x,
            Err(e) => {
                log::warn!("accept: {e}");
                // brief pause so an EMFILE/storm doesn't spin the
                // accept loop at full CPU
                tokio::time::sleep(std::time::Duration::from_millis(50)).await;
                continue;
            }
        };
        let h = h.clone();
        tokio::spawn(async move {
            if let Err(e) = handle_client(stream, h).await {
                log::debug!("client: {e}");
            }
        });
    }
}

async fn handle_client(mut c: TcpStream, h: Handler) -> Result<()> {
    // greeting
    let mut n = [0u8; 1];
    c.read_exact(&mut n).await?;
    // RFC 1928: next byte is NMETHODS, then that many method bytes.
    let mut nm = [0u8; 1];
    c.read_exact(&mut nm).await?;
    let mut methods = vec![0u8; nm[0] as usize];
    if !methods.is_empty() {
        c.read_exact(&mut methods).await?;
    }
    c.write_all(&[0x05, 0x00]).await?; // no auth

    // request
    let mut head = [0u8; 3];
    c.read_exact(&mut head).await?;
    let cmd = head[1];
    match cmd {
        0x01 => handle_connect(&mut c, h).await,
        0x03 => handle_udp(c, h).await,
        _ => {
            c.write_all(&reply_err(0x07)).await?; // command not supported
            Ok(())
        }
    }
}

async fn dial_origin(h: &Handler, origin: &str) -> Result<masque::Tunnel> {
    // Snapshot the edge list under the lock and dial OUTSIDE it: a
    // dial is QUIC + TLS + CONNECT (~0.5-1 s); holding the pool lock
    // across dials serialized every concurrent client CONNECT —
    // parallel clients (Telegram) timed out, retried, and exhausted
    // the FD limit.
    let edges = {
        let mut p = h.pool.lock().await;
        match &mut *p {
            Pool::Bundle(edges) => edges.clone(),
            Pool::Keychain(pool) => {
                // the Keychain dial needs the pool's retry state
                // (&mut): this mode keeps the lock for now.
                return pool.dial(origin, h.verbose).await;
            }
        }
    };
    recovery::dial_edges(&edges, origin, h.verbose, false).await
}

async fn handle_connect(c: &mut TcpStream, h: Handler) -> Result<()> {
    let (host, port) = read_addr(c).await?;
    let origin = origin_of(&host, port);
    match dial_origin(&h, &origin).await {
        Ok(mut tunnel) => {
            c.write_all(&reply_ok()).await?;
            if h.verbose {
                log::info!("tunnel {origin} established");
            }
            let (mut cr, mut cw) = tokio::io::split(c);
            let (mut tr, mut tw) = tokio::io::split(&mut tunnel);
            let up = async { tokio::io::copy(&mut cr, &mut tw).await };
            let down = async { tokio::io::copy(&mut tr, &mut cw).await };
            tokio::pin!(up, down);
            // EITHER direction ending tears the tunnel down. join!
            // waited for both forever: a relay that never EOFs a
            // CONNECT whose client went away kept the task, the edge
            // TLS/QUIC connection and both sockets open — churning
            // clients (Telegram) exhausted FDs until restart.
            let client_gone = tokio::select! {
                _ = up.as_mut() => true,
                _ = down.as_mut() => false,
            };
            if client_gone {
                // the client closed its write side; a response tail may
                // still be in flight — drain it, bounded.
                let _ = tokio::time::timeout(
                    std::time::Duration::from_secs(15),
                    down,
                )
                .await;
            }
            // drop (implicit at return): the tunnel's writer channel
            // ends → the relay connection shuts down → the reader/writer
            // tasks exit. Nothing leaks.
            Ok(())
        }
        Err(e) => {
            log::warn!("CONNECT {origin} failed: {e:#}");
            c.write_all(&reply_err(0x04)).await?; // host unreachable
            Ok(())
        }
    }
}

async fn handle_udp(c: TcpStream, h: Handler) -> Result<()> {
    // client sends its UDP socket address; we bind ours and reply
    let mut c = c; // owned after the move from handle_client
    let _ = read_addr(&mut c).await?;
    let bound = Arc::new(UdpSocket::bind("127.0.0.1:0").await?);
    let local = bound.local_addr()?;
    let mut rep = reply_ok();
    match local {
        std::net::SocketAddr::V4(v4) => {
            rep[3] = 0x01;
            rep[4..8].copy_from_slice(&v4.ip().octets());
            rep[8..10].copy_from_slice(&v4.port().to_be_bytes());
        }
        std::net::SocketAddr::V6(v6) => {
            rep[3] = 0x04;
            rep[4..20].copy_from_slice(&v6.ip().octets());
            rep[20..22].copy_from_slice(&v6.port().to_be_bytes());
        }
    }
    c.write_all(&rep).await?;
    c.flush().await?;
    // association lifetime = the client's TCP connection. When it
    // closes, `gone` fires and every cached tunnel tears down (the
    // map clears and each reader task selects on `gone` too) — the
    // old loop blocked on recv_from forever and leaked the tunnels.
    let (gone_tx, mut gone_rx) = tokio::sync::watch::channel(false);
    let gone_tx2 = gone_tx.clone();
    let (mut cr, _cw) = tokio::io::split(c);
    tokio::spawn(async move {
        let mut sink = tokio::io::sink();
        let _ = tokio::io::copy(&mut cr, &mut sink).await;
        let _ = gone_tx2.send(true);
    });

    // destination -> established tunnel + the client UDP address it belongs to
    let streams: Arc<
        Mutex<HashMap<String, (Arc<AsyncMutex<masque::Tunnel>>, std::net::SocketAddr)>>,
    > = Arc::new(Mutex::new(HashMap::new()));
    let mut buf = [0u8; 65535];
    loop {
        let (n, from) = tokio::select! {
            _ = gone_rx.changed() => break,
            r = bound.recv_from(&mut buf) => match r {
                Ok(x) => x,
                Err(e) => {
                    let _ = gone_tx.send(true);
                    return Err(e).context("udp recv");
                }
            },
        };
        if n < 4 {
            continue;
        }
        // parse SOCKS datagram: ATYP addr port payload
        let pkt = &buf[..n];
        let Some((addr, port, hdr_len)) = parse_datagram_head(pkt) else {
            continue;
        };
        let origin = origin_of(&addr, port);
        let payload = pkt[hdr_len..].to_vec();

        // establish lazily; reader task replies to the client via `bound`
        let existing = {
            let m = streams.lock().unwrap();
            m.get(&origin).cloned()
        };
        let (st, _) = match existing {
            Some(e) => e,
            None => {
                let t = match dial_origin(&h, &origin).await {
                    Ok(t) => t,
                    Err(e) => {
                        log::warn!("udp dial {origin} failed: {e:#}");
                        continue;
                    }
                };
                let t = Arc::new(AsyncMutex::new(t));
                let reader_bound = bound.clone();
                let reader_t = t.clone();
                let map = streams.clone();
                let origin2 = origin.clone();
                let port2 = port;
                let mut rx_gone = gone_rx.clone();
                tokio::spawn(async move {
                    let mut chunk = [0u8; 65535];
                    loop {
                        // end on tunnel EOF OR the association dying —
                        // the lock+read is cancel-safe
                        let nread = tokio::select! {
                            _ = rx_gone.changed() => 0,
                            n = async {
                                let mut g = reader_t.lock().await;
                                tokio::io::AsyncReadExt::read(&mut *g, &mut chunk).await
                            } => n.unwrap_or(0),
                        };
                        if nread == 0 {
                            break;
                        }
                        // SOCKS UDP reply head: RSV(2) FRAG(1) ATYP addr port
                        let mut dgram = vec![0x00, 0x00, 0x00];
                        let hname = crate::masque::host_of(&origin2);
                        if let Ok(v6) = hname.parse::<std::net::Ipv6Addr>() {
                            dgram.push(0x04);
                            dgram.extend_from_slice(&v6.octets());
                        } else if let Some(ip4) = host_ip(&origin2) {
                            dgram.push(0x01);
                            dgram.extend_from_slice(&ip4.octets());
                        } else {
                            dgram.push(0x03);
                            dgram.push(hname.len() as u8);
                            dgram.extend_from_slice(hname.as_bytes());
                        }
                        dgram.extend_from_slice(&port2.to_be_bytes());
                        dgram.extend_from_slice(&chunk[..nread]);
                        let _ = reader_bound.send_to(&dgram, from).await;
                    }
                    map.lock().unwrap().remove(&origin2);
                });
                let e = (t, from);
                streams.lock().unwrap().insert(origin.clone(), e.clone());
                e
            }
        };
        let mut guard = st.lock().await;
        if let Err(e) = tokio::io::AsyncWriteExt::write_all(&mut *guard, &payload).await {
            log::warn!("udp write {origin}: {e}");
        }
    }
    // client gone: drop the map's tunnel refs; the readers exit on
    // `gone`, drop theirs, and each tunnel's writer channel ends →
    // relay connection shutdown. Nothing leaks.
    streams.lock().unwrap().clear();
    Ok(())
}

fn host_ip(origin: &str) -> Option<std::net::Ipv4Addr> {
    use std::net::ToSocketAddrs;
    origin.to_socket_addrs().ok()?.find_map(|a| match a {
        std::net::SocketAddr::V4(v4) => Some(*v4.ip()),
        _ => None,
    })
}

/// host:port with IPv6 literals bracketed (RFC 3986): the SOCKS
/// ATYP-4 host is a bare v6 literal — "[v6]:80", never "v6:80".
fn origin_of(host: &str, port: u16) -> String {
    if host.contains(':') {
        format!("[{host}]:{port}")
    } else {
        format!("{host}:{port}")
    }
}

/// Parse the SOCKS5 datagram head; returns (host, port, header length).
fn parse_datagram_head(pkt: &[u8]) -> Option<(String, u16, usize)> {
    if pkt.is_empty() {
        return None;
    }
    match pkt[0] {
        0x01 if pkt.len() >= 10 => {
            let ip = std::net::Ipv4Addr::new(pkt[1], pkt[2], pkt[3], pkt[4]);
            let port = u16::from_be_bytes([pkt[5], pkt[6]]);
            Some((ip.to_string(), port, 7))
        }
        0x03 if pkt.len() >= 2 => {
            let l = pkt[1] as usize;
            if pkt.len() < 2 + l + 2 {
                return None;
            }
            let host = String::from_utf8_lossy(&pkt[2..2 + l]).to_string();
            let port = u16::from_be_bytes([pkt[2 + l], pkt[3 + l]]);
            Some((host, port, 2 + l + 2))
        }
        0x04 if pkt.len() >= 22 => {
            let ip = std::net::Ipv6Addr::from(<[u8; 16]>::try_from(&pkt[1..17]).expect("16"));
            let port = u16::from_be_bytes([pkt[17], pkt[18]]);
            Some((ip.to_string(), port, 19))
        }
        _ => None,
    }
}
