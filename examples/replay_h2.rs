//! Dial with Go's exact HEADERS block bytes (fresh token caveats noted).
use std::sync::Arc;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio_rustls::TlsConnector;

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    // Go client's full flight (preface + settings + winupd + headers) —
    // but rebuild the HEADERS from OUR current token to keep the token fresh.
    let go = std::fs::read("/tmp/go.h2dump")?;
    let flight_head = &go[..24 + 33 + 13]; // preface + settings + winupd

    // our HEADERS frame with the CURRENT bundle token, Go-encoded block
    let origin = "example.com:80";
    let bun = relayd::tokens::Bundle::load("tokens/bundle.json")?;
    let blobs = bun.all();
    let blob = relayd::tokens::best_for(&blobs, "Fastly")?;
    let scheme = if blob.lead == 0x00 {
        "PrivateToken"
    } else {
        "PrivacyToken"
    };
    let fields = vec![
        (b":method".to_vec(), b"CONNECT".to_vec()),
        (b":authority".to_vec(), origin.as_bytes().to_vec()),
        (b"priority".to_vec(), b"i".to_vec()),
        (
            b"proxy-authorization".to_vec(),
            format!("{} token={}", scheme, blob.b64).into_bytes(),
        ),
    ];
    let mut enc = httlib_hpack::Encoder::default();
    let mut block = Vec::new();
    for (n, v) in &fields {
        enc.encode(
            (n.clone(), v.clone(), httlib_hpack::Encoder::BEST_FORMAT),
            &mut block,
        )
        .ok();
    }
    let mut headers_frame = Vec::new();
    headers_frame.extend_from_slice(&(block.len() as u32).to_be_bytes()[1..4]);
    headers_frame.push(0x01);
    headers_frame.push(0x04);
    headers_frame.extend_from_slice(&1u32.to_be_bytes()[1..4]);
    headers_frame.extend_from_slice(&block);

    let host = "us-pst.exp.fastly-masque.net:2495";
    let sni = "us-pst.exp.fastly-masque.net";
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let cfg = relayd::tls::relay_config(None, provider)?;
    let connector = TlsConnector::from(Arc::new(cfg));
    let tcp = tokio::net::TcpStream::connect(host).await?;
    tcp.set_nodelay(true).ok();
    let name = rustls::pki_types::ServerName::try_from(sni.to_string())?;
    let mut tls = connector.connect(name, tcp).await?;
    println!("tls ok alpn={:?}", tls.get_ref().1.alpn_protocol());

    // Go writes: preface | settings | winupd | headers — 4 records
    tls.write_all(flight_head).await?; // preface + settings + winupd
    tls.flush().await?;
    tls.write_all(&headers_frame).await?;
    tls.flush().await?;
    println!(
        "flight sent ({} + {} bytes)",
        flight_head.len(),
        headers_frame.len()
    );

    let mut buf = vec![0u8; 16384];
    let mut got = Vec::new();
    for _ in 0..3 {
        match tokio::time::timeout(std::time::Duration::from_secs(10), tls.read(&mut buf)).await {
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
        hex::encode(&got[..got.len().min(120)])
    );
    Ok(())
}
