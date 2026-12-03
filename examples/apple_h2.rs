//! Try the native client's CURRENT proven path from Rust: TLS 1.3 h2 to the
//! Apple ingress with the captured rotating SNI, chaining CONNECT (Apple PAT)
//! to the Fastly edge, then an origin CONNECT with the Fastly token.

use std::sync::Arc;

use anyhow::{bail, Context, Result};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio_rustls::TlsConnector;

const EDGE_IP: &str = "17.248.195.29:443";
const SNI: &str = "-vm.w24ho41a5jjrp4.sru"; // captured from the native session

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

fn b64token(scheme: &str, blob: &relayd::tokens::Blob) -> String {
    format!("{} token={}", scheme, blob.b64)
}

#[tokio::main]
async fn main() -> Result<()> {
    let bun = relayd::tokens::Bundle::load("/tmp/fresh_bundle.json")?;
    let bun = relayd::tokens::Bundle::load("tokens/bundle.json")?;
    let blobs = bun.all();
    let apple = relayd::tokens::best_for(&blobs, "Apple").context("no Apple PAT in bundle")?;
    // egress relay from argv[1]: Fastly | Apple_Relay | Apple_Native_Relay ...
    let exit_vendor = std::env::args().nth(1).unwrap_or_else(|| "Fastly".into());
    let next_relay = match exit_vendor.as_str() {
        "Fastly" => "us-pst.exp.fastly-masque.net:2495".to_string(),
        "Apple_Relay" => "apple-relay.apple.com:443".to_string(),
        "Apple_Native_Relay" => "apple-native-relay.apple.com:443".to_string(),
        other => other.to_string(),
    };
    let origin = std::env::args()
        .nth(2)
        .unwrap_or_else(|| "example.com:443".into());
    let fastly = relayd::tokens::best_for(&blobs, &exit_vendor)?;
    let apple_scheme = if apple.lead == 0x00 {
        "PrivateToken"
    } else {
        "PrivacyToken"
    };
    let fastly_scheme = if fastly.lead == 0x00 {
        "PrivateToken"
    } else {
        "PrivacyToken"
    };
    println!(
        "tokens: apple keyID {} ({}), exit {} keyID {} ({}); next relay {next_relay}; origin {origin}",
        hex::encode(apple.key_id),
        apple_scheme,
        exit_vendor,
        hex::encode(fastly.key_id),
        fastly_scheme,
    );

    // ---- TLS 1.3 to the Apple ingress with the captured rotating SNI ----
    // rustls rejects "-vm..." as a DNS name; BoringSSL sends the SNI verbatim.
    let mut builder = boring::ssl::SslConnector::builder(boring::ssl::SslMethod::tls())?;
    builder.set_alpn_protos(b"\x02h2")?;
    builder.set_verify(boring::ssl::SslVerifyMode::NONE); // RPK/cert TOFU
                                                          // offer server_certificate_types = [RawPublicKey] (RFC 7250)
    builder
        .set_server_certificate_types(&[boring::ssl::CertificateType::RAW_PUBLIC_KEY])
        .ok();
    // RPK handshakes require a custom verify callback (set_verify(NONE) is not
    // enough — BoringSSL still runs the RPK verify path and fails without one)
    builder.set_custom_verify_callback(
        boring::ssl::SslVerifyMode::PEER,
        |_ssl| Ok(()), // TOFU: accept the edge's raw public key
    );
    let cx = builder.build().configure()?;

    // optional SOCKS5 upstream (e.g. the working Go relayd) to reach the edge
    let socks = std::env::args()
        .find(|a| a.starts_with("--socks="))
        .map(|a| a[8..].to_string());
    let tcp = match socks {
        Some(proxy) => {
            let t = tokio::net::TcpStream::connect(&proxy).await?;
            t.set_nodelay(true).ok();
            socks5_connect(t, &format!("{}:443", "apple-relay.apple.com")).await?
        }
        None => {
            let t = tokio::net::TcpStream::connect(EDGE_IP).await?;
            t.set_nodelay(true).ok();
            t
        }
    };
    let mut tls = tokio_boring::connect(cx, SNI, tcp)
        .await
        .context("tls to apple ingress")?;
    println!("tls ok (boring)");

    // ---- h2 preface + settings (enable connect protocol) ----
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

    // ---- stream 1: chaining CONNECT to the next relay (Fastly edge) ----
    let uuid = uuid_v4();
    let chain_block = hpack_encode(&[
        (":method", "CONNECT".into()),
        (":authority", next_relay.clone()),
        ("priority", "i".into()),
        ("proxy-authorization", b64token(apple_scheme, apple)),
        ("listener-association", uuid.clone()),
    ])?;
    out.extend_from_slice(&frame_bytes(0x1, 0x4, 1, &chain_block));
    tls.write_all(&out).await?;
    tls.flush().await?;
    println!(
        "preface + chaining CONNECT sent ({}B block)",
        chain_block.len()
    );

    // ---- read the chaining response ----
    let mut chain_status = String::new();
    loop {
        let (typ, flags, sid, payload) = read_frame(&mut tls).await?;
        println!(
            "frame type={typ} flags={flags:02x} sid={sid} len={}",
            payload.len()
        );
        match typ {
            0x4 => {
                if flags & 0x1 == 0 {
                    tls.write_all(&frame_bytes(0x4, 0x1, 0, &[])).await?;
                }
            }
            0x1 => {
                let mut dec = httlib_hpack::Decoder::default();
                let mut got = Vec::new();
                if dec
                    .decode_exact(
                        &mut { payload }
                            .clone()
                            .into_iter()
                            .collect::<Vec<u8>>()
                            .as_mut() as &mut Vec<u8>,
                        &mut got,
                    )
                    .is_ok()
                {
                    for (k, v, _) in &got {
                        println!(
                            "  hdr {} = {}",
                            String::from_utf8_lossy(k),
                            String::from_utf8_lossy(v)
                        );
                    }
                    if let Some((_, v, _)) = got.iter().find(|(k, _, _)| k == b":status") {
                        chain_status = String::from_utf8_lossy(v).to_string();
                    }
                }
                if flags & 0x1 != 0 {
                    break;
                }
            }
            0x7 => bail!("goaway: {:?}", payload),
            _ => {}
        }
    }
    println!("chaining CONNECT status: {chain_status}");
    if !chain_status.starts_with('2') {
        bail!("chaining rejected: {chain_status}");
    }

    // ---- stream 3: origin CONNECT with the Fastly token ----
    let origin_block = hpack_encode(&[
        (":method", "CONNECT".into()),
        (":authority", origin.clone()),
        ("priority", "i".into()),
        ("proxy-authorization", b64token(fastly_scheme, fastly)),
        ("sec-ch-geohash", "\"wx4f\"".into()),
    ])?;
    let mut out2 = frame_bytes(0x1, 0x4, 3, &origin_block);
    out2.extend_from_slice(&frame_bytes(0x0, 0x0, 3, b""));
    tls.write_all(&out2).await?;
    tls.flush().await?;
    println!("origin CONNECT sent (stream 3)");

    let mut origin_status = String::new();
    for _ in 0..8 {
        let (typ, flags, sid, payload) =
            match tokio::time::timeout(std::time::Duration::from_secs(12), read_frame(&mut tls))
                .await
            {
                Ok(r) => r?,
                Err(_) => {
                    println!("timeout waiting frames");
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
                }
            }
            0x1 => {
                let mut dec = httlib_hpack::Decoder::default();
                let mut got = Vec::new();
                if dec
                    .decode_exact(
                        &mut { payload }
                            .clone()
                            .into_iter()
                            .collect::<Vec<u8>>()
                            .as_mut() as &mut Vec<u8>,
                        &mut got,
                    )
                    .is_ok()
                {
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
                if sid == 3 && (flags & 0x1 != 0 || !origin_status.is_empty()) {
                    break;
                }
            }
            0x7 => bail!("goaway: {:?}", payload),
            0x3 => bail!("rst stream {sid}"),
            _ => {}
        }
    }
    println!("origin CONNECT status: {origin_status}");
    if origin_status.starts_with('2') {
        println!("🎉 TWO-HOP TUNNEL OVER RUST ESTABLISHED");
    }
    Ok(())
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

/// Minimal SOCKS5 CONNECT (no auth) through `proxy` to `target host:port`.
async fn socks5_connect(
    mut s: tokio::net::TcpStream,
    target: &str,
) -> Result<tokio::net::TcpStream> {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    s.write_all(&[0x05, 0x01, 0x00]).await?;
    let mut r = [0u8; 2];
    s.read_exact(&mut r).await?;
    if r != [0x05, 0x00] {
        anyhow::bail!("socks5: bad method reply");
    }
    // ATYP domain
    let (host, port) = target
        .rsplit_once(':')
        .ok_or_else(|| anyhow::anyhow!("bad target"))?;
    let mut req = vec![0x05, 0x01, 0x00, 0x03, host.len() as u8];
    req.extend_from_slice(host.as_bytes());
    req.extend_from_slice(&port.parse::<u16>()?.to_be_bytes());
    s.write_all(&req).await?;
    let mut hdr = [0u8; 4];
    s.read_exact(&mut hdr).await?;
    if hdr[1] != 0x00 {
        anyhow::bail!("socks5: connect status {}", hdr[1]);
    }
    let skip = match hdr[3] {
        0x01 => 4 + 2,
        0x03 => 1 + 2, // len byte read next
        0x04 => 16 + 2,
        _ => anyhow::bail!("socks5: bad atyp"),
    };
    if hdr[3] == 0x03 {
        let mut l = [0u8; 1];
        s.read_exact(&mut l).await?;
        let mut rest = vec![0u8; l[0] as usize + 2];
        s.read_exact(&mut rest).await?;
    } else {
        let mut rest = vec![0u8; skip];
        s.read_exact(&mut rest).await?;
    }
    Ok(s)
}
