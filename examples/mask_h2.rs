//! Dial the Apple ingress over TCP h2 with rustls OFFERING RFC 7250 RPK
//! (the native client's TCP-h2 path), then chaining CONNECT + origin CONNECT.
//! usage: mask_h2.rs [ingress-ip:443] [next-relay] [origin]

use std::sync::Arc;

use anyhow::{bail, Context, Result};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio_rustls::TlsConnector;

fn frame_bytes(typ: u8, flags: u8, sid: u32, payload: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(9 + payload.len());
    out.extend_from_slice(&(payload.len() as u32).to_be_bytes()[1..4]);
    out.push(typ);
    out.push(flags);
    out.extend_from_slice(&sid.to_be_bytes());
    out.extend_from_slice(payload);
    out
}

async fn read_frame(
    r: &mut (impl tokio::io::AsyncReadExt + Unpin),
) -> Result<(u8, u8, u32, Vec<u8>)> {
    let mut hdr = [0u8; 9];
    r.read_exact(&mut hdr).await?;
    let len = ((hdr[0] as usize) << 16) | ((hdr[1] as usize) << 8) | hdr[2] as usize;
    let mut payload = vec![0u8; len];
    if len > 0 {
        r.read_exact(&mut payload).await?;
    }
    Ok((
        hdr[3],
        hdr[4],
        u32::from_be_bytes([hdr[5], hdr[6], hdr[7], hdr[8]]),
        payload,
    ))
}

fn hpack_encode(fields: &[(&str, String)]) -> Result<Vec<u8>> {
    let mut enc = httlib_hpack::Encoder::default();
    let mut out = Vec::new();
    for (n, v) in fields {
        enc.encode(
            (
                n.as_bytes().to_vec(),
                v.clone().into_bytes(),
                0x1 | 0x2 | 0x4,
            ),
            &mut out,
        )
        .map_err(|e| anyhow::anyhow!("hpack: {e:?}"))?;
    }
    Ok(out)
}

fn uuid_v4() -> String {
    use rand::RngCore;
    let mut b = [0u8; 16];
    rand::thread_rng().fill_bytes(&mut b);
    b[6] = (b[6] & 0x0f) | 0x40;
    b[8] = (b[8] & 0x3f) | 0x80;
    let h = hex::encode(b);
    format!(
        "{}-{}-{}-{}-{}",
        &h[0..8],
        &h[8..12],
        &h[12..16],
        &h[16..20],
        &h[20..32]
    )
}

#[tokio::main]
async fn main() -> Result<()> {
    env_logger::Builder::from_env(env_logger::Env::default().default_filter_or("debug")).init();
    let ingress = std::env::args()
        .nth(1)
        .unwrap_or_else(|| "17.248.152.134:443".into());
    let sni = std::env::args()
        .nth(2)
        .unwrap_or_else(|| "mask.icloud.com".into());
    let next_relay = std::env::args()
        .nth(3)
        .unwrap_or_else(|| "us-pst.exp.fastly-masque.net:2495".into());
    let origin = std::env::args()
        .nth(4)
        .unwrap_or_else(|| "ifconfig.me:80".into());
    let exit_vendor = std::env::args().nth(5).unwrap_or_else(|| "Fastly".into());

    let bun = relayd::tokens::Bundle::load("/tmp/fresh_bundle.json")?;
    let blobs = bun.all();
    let apple = relayd::tokens::best_for(&blobs, "Apple")?;
    let exit_tok = relayd::tokens::best_for(&blobs, &exit_vendor)?;
    let apple_scheme = if apple.lead == 0x00 {
        "PrivateToken"
    } else {
        "PrivacyToken"
    };
    let exit_scheme = if exit_tok.lead == 0x00 {
        "PrivateToken"
    } else {
        "PrivacyToken"
    };
    println!(
        "ingress {ingress} sni {sni}; apple keyID {} ({}); exit {exit_vendor} keyID {} ({}); next {next_relay}; origin {origin}",
        hex::encode(apple.key_id), apple_scheme, hex::encode(exit_tok.key_id), exit_scheme
    );

    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    // rpk_config: offers the RFC 7250 rpk extension, TOFU-verifies the server
    let plain = std::env::args().any(|a| a == "--plain");
    let cfg = if plain {
        relayd::tls::relay_config(None, provider)?
    } else {
        relayd::tls::rpk_config(None, provider)?
    };
    let connector = TlsConnector::from(Arc::new(cfg));
    let tcp = tokio::net::TcpStream::connect(&ingress).await?;
    tcp.set_nodelay(true).ok();
    let name = rustls::pki_types::ServerName::try_from(sni.clone())?;
    let mut tls = connector
        .connect(name, tcp)
        .await
        .context("tls to ingress")?;
    let alpn = tls
        .get_ref()
        .1
        .alpn_protocol()
        .map(|p| String::from_utf8_lossy(p).to_string());
    println!("tls ok alpn={alpn:?}");

    if std::env::args().any(|a| a == "--goflight") {
        let flight = std::fs::read("/tmp/go_ak.h2dump")?;
        tls.write_all(&flight).await?;
        tls.flush().await?;
        println!("go flight replayed ({} bytes)", flight.len());
        let mut buf = vec![0u8; 16384];
        let mut got = Vec::new();
        for _ in 0..3 {
            match tokio::time::timeout(std::time::Duration::from_secs(10), tls.read(&mut buf)).await
            {
                Ok(Ok(0)) => {
                    println!("eof");
                    break;
                }
                Ok(Ok(n)) => got.extend_from_slice(&buf[..n]),
                Ok(Err(e)) => {
                    println!("read err {e}");
                    break;
                }
                Err(_) => {
                    println!("timeout");
                    break;
                }
            }
        }
        println!(
            "got {} bytes: {}",
            got.len(),
            hex::encode(&got[..got.len().min(80)])
        );
        return Ok(());
    }
    let mut out = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n".to_vec();
    let mut settings = Vec::new();
    for (id, v) in [(0x8u16, 1u32), (0x3, 100), (0x4, 0x100000), (0x5, 0x4000)] {
        settings.extend_from_slice(&id.to_be_bytes());
        settings.extend_from_slice(&v.to_be_bytes());
    }
    out.extend_from_slice(&frame_bytes(0x4, 0, 0, &settings));
    out.extend_from_slice(&frame_bytes(
        0x8,
        0,
        0,
        &(0x100000u32 - 65535).to_be_bytes(),
    ));

    let uuid = uuid_v4();
    let single = std::env::args().any(|a| a == "--single");
    let chain_block = std::env::var("H2BLOCK")
        .ok()
        .and_then(|f| std::fs::read(&f).ok())
        .unwrap_or_else(|| {
            if single {
                // direct single-hop dial: :authority = origin, exit vendor token
                hpack_encode(&[
                    (":method", "CONNECT".into()),
                    (":authority", origin.clone()),
                    ("priority", "i".into()),
                    (
                        "proxy-authorization",
                        format!("{} token={}", exit_scheme, exit_tok.b64),
                    ),
                    ("sec-ch-geohash", "\"wx4f\"".into()),
                ])
                .unwrap_or_default()
            } else {
                hpack_encode(&[
                    (":method", "CONNECT".into()),
                    (":authority", next_relay.clone()),
                    ("priority", "i".into()),
                    (
                        "proxy-authorization",
                        format!("{} token={}", apple_scheme, apple.b64),
                    ),
                    ("listener-association", uuid),
                ])
                .unwrap_or_default()
            }
        });
    // four separate TLS records, mirroring Go's per-Write record boundaries
    // four separate TLS records, mirroring Go's per-Write record boundaries
    let mut settings = Vec::new();
    for (id, v) in [(0x8u16, 1u32), (0x3, 100), (0x4, 0x100000), (0x5, 0x4000)] {
        settings.extend_from_slice(&id.to_be_bytes());
        settings.extend_from_slice(&v.to_be_bytes());
    }
    let rec_preface = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n".to_vec();
    let rec_settings = frame_bytes(0x4, 0, 0, &settings);
    let rec_winupd = frame_bytes(0x8, 0, 0, &(0x100000u32 - 65535).to_be_bytes());
    let rec_chain = frame_bytes(0x1, 0x4, 1, &chain_block);
    for r in [&rec_preface, &rec_settings, &rec_winupd, &rec_chain] {
        tls.write_all(r).await?;
        tls.flush().await?;
    }
    println!("preface + chaining CONNECT sent");

    let mut chain_status = String::new();
    loop {
        let (typ, flags, sid, mut payload) = read_frame(&mut tls).await?;
        println!(
            "frame type={typ} flags={flags:02x} sid={sid} len={}",
            payload.len()
        );
        match typ {
            0x4 => {
                if flags & 0x1 == 0 {
                    tls.write_all(&frame_bytes(0x4, 0x1, 0, &[])).await?;
                    tls.flush().await?;
                }
            }
            0x1 => {
                let mut dec = httlib_hpack::Decoder::default();
                let mut got = Vec::new();
                if dec.decode_exact(&mut payload, &mut got).is_ok() {
                    for (k, v, _) in &got {
                        println!(
                            "  hdr {} = {}",
                            String::from_utf8_lossy(k),
                            String::from_utf8_lossy(v)
                        );
                    }
                    {
                        if let Some((_, v, _)) = got.iter().find(|(k, _, _)| k == b":status") {
                            chain_status = String::from_utf8_lossy(v).to_string();
                            println!("  STATUS {chain_status}");
                        }
                    }
                }
                if sid == 1 && chain_status.starts_with('2') || sid == 1 && flags & 0x1 != 0 {
                    break;
                }
            }
            0x7 => bail!("goaway: {:?}", payload),
            0x3 => bail!("rst on chain stream"),
            _ => {}
        }
    }
    println!("chaining status: {chain_status}");
    if !chain_status.starts_with('2') {
        bail!("chaining rejected");
    }
    if single {
        // single-hop: stream 1 IS the origin tunnel
        let get = format!(
            "GET / HTTP/1.1\r\nHost: {}\r\nUser-Agent: relayd-exit-test/0.1\r\nConnection: close\r\n\r\n",
            origin.rsplit_once(':').map(|x| x.0).unwrap_or(&origin)
        );
        tls.write_all(&frame_bytes(0x0, 0x0, 1, get.as_bytes()))
            .await?;
        tls.flush().await?;
        println!("GET sent on stream 1");
        let mut buf = vec![0u8; 16384];
        let mut got = Vec::new();
        for _ in 0..3 {
            match tokio::time::timeout(std::time::Duration::from_secs(10), tls.read(&mut buf)).await
            {
                Ok(Ok(0)) => {
                    println!("eof");
                    break;
                }
                Ok(Ok(n)) => got.extend_from_slice(&buf[..n]),
                Ok(Err(e)) => {
                    println!("read err {e}");
                    break;
                }
                Err(_) => {
                    println!("timeout");
                    break;
                }
            }
        }
        println!(
            "got {} bytes: {}",
            got.len(),
            String::from_utf8_lossy(&got[..got.len().min(400)])
        );
        return Ok(());
    }

    let origin_block = hpack_encode(&[
        (":method", "CONNECT".into()),
        (":authority", origin.clone()),
        ("priority", "i".into()),
        (
            "proxy-authorization",
            format!("{} token={}", exit_scheme, exit_tok.b64),
        ),
        ("sec-ch-geohash", "\"wx4f\"".into()),
    ])?;
    tls.write_all(&frame_bytes(0x1, 0x4, 3, &origin_block))
        .await?;
    tls.flush().await?;
    println!("origin CONNECT sent (stream 3)");

    if origin.ends_with(":80") {
        tls.write_all(&frame_bytes(0x0, 0x0, 3, b"")).await?;
    }
    let mut origin_status = String::new();
    let mut body = Vec::new();
    for _ in 0..10 {
        let (typ, flags, sid, mut payload) =
            match tokio::time::timeout(std::time::Duration::from_secs(12), read_frame(&mut tls))
                .await
            {
                Ok(r) => r?,
                Err(_) => {
                    println!("timeout");
                    break;
                }
            };
        println!(
            "frame type={typ} flags={flags:02x} sid={sid} len={}",
            payload.len()
        );
        match typ {
            0x4 => {
                if flags & 0x1 == 0 {
                    tls.write_all(&frame_bytes(0x4, 0x1, 0, &[])).await?;
                    tls.flush().await?;
                }
            }
            0x1 => {
                let mut dec = httlib_hpack::Decoder::default();
                let mut got = Vec::new();
                if dec.decode_exact(&mut payload, &mut got).is_ok() {
                    for (k, v, _) in &got {
                        println!(
                            "  hdr {} = {}",
                            String::from_utf8_lossy(k),
                            String::from_utf8_lossy(v)
                        );
                    }
                    if sid == 3 {
                        if let Some((_, v, _)) = got.iter().find(|(k, _, _)| k == b":status") {
                            origin_status = String::from_utf8_lossy(v).to_string();
                        }
                    }
                }
                if sid == 3 && origin_status.starts_with('2') {
                    if origin.ends_with(":80") {
                        let get = format!("GET / HTTP/1.1\r\nHost: {}\r\nUser-Agent: relayd-exit-test/0.1\r\nConnection: close\r\n\r\n", origin.rsplit_once(':').map(|x| x.0).unwrap_or(&origin));
                        tls.write_all(&frame_bytes(0x0, 0x0, 3, get.as_bytes()))
                            .await?;
                        tls.flush().await?;
                    }
                }
                if sid == 3
                    && (flags & 0x1 != 0 || !origin_status.is_empty() && !origin.ends_with(":80"))
                {
                    break;
                }
            }
            0x0 => {
                if sid == 3 && !payload.is_empty() {
                    body.extend_from_slice(&payload);
                    if body.windows(4).any(|w| w == b"\r\n\r\n") || body.len() > 2048 {
                        break;
                    }
                }
            }
            0x7 => bail!("goaway: {:?}", payload),
            0x3 => bail!("rst on origin stream {sid}"),
            _ => {}
        }
    }
    println!("origin status: {origin_status}");
    if !body.is_empty() {
        println!("---- body ----");
        println!("{}", String::from_utf8_lossy(&body));
    }
    Ok(())
}
