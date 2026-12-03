//! h3 CONNECT to the Apple ingress (mask.icloud.com:443) over QUIC with the
//! vendored rustls RPK verifier + the h3 crate (proper SETTINGS/QPACK).
use anyhow::Context as _;
use std::sync::Arc;

fn qvarint(v: u64) -> Vec<u8> {
    if v < 0x40 {
        vec![v as u8]
    } else if v < 0x4000 {
        [(v >> 8) as u8 | 0x40, v as u8].into()
    } else if v < 0x4000_0000 {
        {
            let b = v.to_be_bytes();
            b[2..6].to_vec()
        }
    } else {
        v.to_be_bytes().to_vec()
    }
}

fn h3_frame(typ: u64, payload: &[u8]) -> Vec<u8> {
    let mut out = qvarint(typ);
    out.extend_from_slice(&qvarint(payload.len() as u64));
    out.extend_from_slice(payload);
    out
}

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    let bun = relayd::tokens::Bundle::load("tokens/bundle.json")?;
    let blobs = bun.all();
    let apple = relayd::tokens::best_for(&blobs, "Apple").context("no Apple PAT")?;
    let fastly = relayd::tokens::best_for(&blobs, "Fastly")?;
    let apple_scheme = if apple.lead == 0x00 { "PrivateToken" } else { "PrivacyToken" };
    let fastly_scheme = if fastly.lead == 0x00 { "PrivateToken" } else { "PrivacyToken" };

    let ip = std::env::var("INGRESS_IP").unwrap_or_else(|_| "17.248.163.74".into());
    let addr = format!("{ip}:443").parse()?;

    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let mut tls = relayd::tls::rpk_config(None, provider.clone())?;
    tls.alpn_protocols = vec![b"h3".to_vec()];
    let qcfg = quinn::ClientConfig::new(Arc::new(quinn::crypto::rustls::QuicClientConfig::try_from(tls)?));
    let mut endpoint = quinn::Endpoint::client("0.0.0.0:0".parse()?)?;
    endpoint.set_default_client_config(qcfg);
    let connecting = endpoint.connect(addr, "mask.icloud.com")?;
    let conn = tokio::time::timeout(std::time::Duration::from_secs(15), connecting).await??;
    println!("QUIC CONNECTED (RPK)");

    let h3_conn = h3_quinn::Connection::new(conn);
    let (mut driver, mut tx) = h3::client::new(h3_conn).await?;
    tokio::spawn(async move {
        let e = driver.wait_idle().await;
        println!("h3 driver done: {e:?}");
    });
    println!("h3 client ready");

    let egress = std::env::var("EXIT_EDGE").unwrap_or_else(|_| "us-pst.exp.fastly-masque.net:2495".into());
    let http_req = http::Request::builder()
        .method("CONNECT")
        .uri("https://us-pst.exp.fastly-masque.net:2495")
        .uri(format!("https://{egress}"))
        .header("priority", "i")
        .header("proxy-authorization", format!("{} token={}", apple_scheme, apple.b64))
        .header("sec-ch-geohash", "\"wx4f\"")
        .body(())
        .unwrap();

    let mut stream = tx.send_request(http_req).await?;
    println!("h3 CONNECT sent");
    // try to read response
    let resp_fut = stream.recv_response();
    match tokio::time::timeout(std::time::Duration::from_secs(15), resp_fut).await {
        Ok(Ok(resp)) => {
            println!("STATUS: {:?}", resp.status());
            for (k, v) in resp.headers() {
                println!("  hdr {}: {:?}", k, String::from_utf8_lossy(v.as_bytes()));
            }
            // send inner TLS ClientHello to the origin (reuse the captured boring hello
    // recorded at /tmp/tunnel_hello.bin if present)
    if let Ok(hello) = std::fs::read("/tmp/tunnel_hello.bin") {
        use h3::client::RequestStream;
        use bytes::Buf as _;
        use bytes::BufMut as _;
        let _ = stream;
        stream.send_data(bytes::Bytes::copy_from_slice(&hello)).await.ok();
        println!("inner hello sent ({}B)", hello.len());
    }
    // read the bidirectional body (tunnel bytes)
            let mut buf = vec![0u8; 4096];
            match tokio::time::timeout(std::time::Duration::from_secs(10), stream.recv_data()).await {
                Ok(Ok(Some(mut chunk))) => {
                    use bytes::Buf as _;
                    let mut tmp = Vec::with_capacity(chunk.remaining());
                    tmp.extend_from_slice(chunk.copy_to_bytes(chunk.remaining()).as_ref());
                    if tmp.first() == Some(&0x16) {
                        let rl = u16::from_be_bytes([tmp[3], tmp[4]]) as usize;
                        println!("TLS ServerHello flight: {} bytes (rec {}); hs type {:?} — origin reached through the two-hop tunnel!",
                            tmp.len(), rl, tmp.get(5));
                    } else {
                        println!("got {}B data (hex {})", tmp.len(), hex::encode(&tmp[..tmp.len().min(32)]));
                    }
                }
                Ok(Ok(None)) => println!("eof"),
                Ok(Err(e)) => println!("recv err: {e:?}"),
                Err(_) => println!("timeout reading tunnel"),
            }
        }
        Ok(Err(e)) => println!("response err: {e:?}"),
        Err(_) => println!("timeout waiting for response"),
    }
    Ok(())
}
