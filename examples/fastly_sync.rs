//! Sync rustls: queue the h2 flight BEFORE the handshake completes so it rides
//! the same flight as Finished (Go's crypto/tls behavior), then finish the
//! handshake and exchange h2.
//! usage: fastly_sync.rs [host:port] [sni] [origin] [tokenfile] [scheme]

use std::sync::Arc;

use anyhow::{Context, Result};
use rustls::pki_types::ServerName;
use std::io::{Read as _, Write as _};

fn frame_bytes(typ: u8, flags: u8, sid: u32, payload: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(9 + payload.len());
    out.extend_from_slice(&(payload.len() as u32).to_be_bytes()[1..4]);
    out.push(typ);
    out.push(flags);
    out.extend_from_slice(&sid.to_be_bytes()[1..4]);
    out.extend_from_slice(payload);
    out
}

fn main() -> Result<()> {
    let host_port = std::env::args()
        .nth(1)
        .unwrap_or_else(|| "us-pst.exp.fastly-masque.net:2495".into());
    let sni = std::env::args()
        .nth(2)
        .unwrap_or_else(|| "us-pst.exp.fastly-masque.net".into());
    let origin = std::env::args()
        .nth(3)
        .unwrap_or_else(|| "example.com:80".into());
    let tokfile = std::env::args()
        .nth(4)
        .unwrap_or_else(|| "/tmp/go_block.bin".into());
    // token embedded in a Go hpack block? simpler: read hpack block file
    let blockfile = std::env::args()
        .nth(4)
        .unwrap_or_else(|| "/tmp/go_block.bin".into());
    let _ = tokfile;

    let block = std::fs::read(&blockfile).context("hpack block file")?;

    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let cfg = relayd::tls::relay_config(None, provider)?;
    let name = ServerName::try_from(sni.clone())?;
    let conn = rustls::ClientConnection::new(Arc::new(cfg), name).context("client conn")?;
    let mut tcp = std::net::TcpStream::connect(&host_port).context("tcp")?;
    tcp.set_nodelay(true).ok();

    let mut conn = conn;

    // queue the ENTIRE h2 flight before the handshake completes — rustls
    // flushes queued app data right after Finished (same flight, like Go)
    let mut settings = Vec::new();
    for (id, v) in [(0x8u16, 1u32), (0x3, 100), (0x4, 0x100000), (0x5, 0x4000)] {
        settings.extend_from_slice(&id.to_be_bytes());
        settings.extend_from_slice(&v.to_be_bytes());
    }
    let mut flight = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n".to_vec();
    flight.extend_from_slice(&frame_bytes(0x4, 0, 0, &settings));
    flight.extend_from_slice(&frame_bytes(
        0x8,
        0,
        0,
        &(0x100000u32 - 65535).to_be_bytes(),
    ));
    flight.extend_from_slice(&frame_bytes(0x1, 0x4, 1, &block));
    use rustls::Connection as _;
    conn.writer().write_all(&flight)?;
    println!("flight queued pre-handshake ({} bytes)", flight.len());

    // drive the handshake to completion
    let mut steps = 0;
    while conn.is_handshaking() {
        conn.complete_io(&mut tcp).context("handshake io")?;
        steps += 1;
        if steps > 20 {
            anyhow::bail!("handshake loop");
        }
    }
    println!(
        "handshake done after {steps} io rounds, alpn={:?}",
        conn.alpn_protocol()
    );

    // read frames until CONNECT response or timeout
    let t0 = std::time::Instant::now();
    let mut buf = [0u8; 16384];
    let mut got = Vec::new();
    while t0.elapsed() < std::time::Duration::from_secs(15) {
        match conn.complete_io(&mut tcp) {
            Ok((r, w)) if r == 0 && w == 0 => {
                println!("idle io");
            }
            Ok(_) => {}
            Err(e) => {
                println!("io err {e}");
                break;
            }
        }
        match conn.reader().read(&mut buf) {
            Ok(0) => {}
            Ok(n) => got.extend_from_slice(&buf[..n]),
            Err(ref e) if e.kind() == std::io::ErrorKind::WouldBlock => {}
            Err(e) => {
                println!("read err {e}");
                break;
            }
        }
        // crude frame scan: look for HEADERS (:status) — just dump hex tail
        if got.len() > 55 {
            println!(
                "got {} bytes total: {}",
                got.len(),
                hex::encode(&got[..got.len().min(160)])
            );
            // look for a HEADERS frame with :status in the raw bytes
            if let Some(pos) = find_status_200(&got) {
                println!(":status found at {pos}");
                break;
            }
        }
        if got.is_empty() {
            continue;
        }
    }
    if got.is_empty() {
        println!("no data within 15s — tarpit");
    }
    Ok(())
}

fn find_status_200(b: &[u8]) -> Option<usize> {
    b.windows(12)
        .position(|w| w == [0x01, 0x00, 0x00, 0x24] || w[..4] == [0x01, 0x00, 0x00, 0x00])
}
