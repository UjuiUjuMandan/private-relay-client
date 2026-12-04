//! h3 CONNECT to the Apple ingress (mask.icloud.com:443) over QUIC with the
//! vendored rustls RPK verifier + the h3 crate (proper SETTINGS/QPACK).
use anyhow::Context as _;
use std::sync::Arc;
use quinn_proto::ConnectionIdGenerator as _;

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
    let tok_vendor = std::env::var("TOK").unwrap_or_else(|_| "Apple".into());
    let tok = relayd::tokens::best_for(&blobs, &tok_vendor).context("no token for vendor")?;
    let apple_scheme = if tok.lead == 0x00 { "PrivateToken" } else { "PrivacyToken" };
    let fastly_scheme = apple_scheme;
    let apple = &tok;
    let fastly = &tok;

    let ingress_host = std::env::var("INGRESS_HOST").unwrap_or_else(|_| "mask.icloud.com".into());
    let ip = std::env::var("INGRESS_IP").unwrap_or_else(|_| "17.248.163.74".into());
    let _ = &ip;
    let ingress_port: u16 = std::env::var("INGRESS_PORT").unwrap_or_else(|_| "443".into()).parse()?;
    let addr = format!("{ip}:{ingress_port}").parse()?;

    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let mut tls = if std::env::var("NO_RPK").is_ok() {
        let mut c = rustls::ClientConfig::builder_with_provider(provider.clone())
            .with_protocol_versions(&[&rustls::version::TLS13])?
            .dangerous()
            .with_custom_certificate_verifier(relayd::tls::PinVerifier::new(None, provider.clone()))
            .with_no_client_auth();
        c
    } else {
        relayd::tls::rpk_config(None, provider.clone())?
    };
    let alpn = std::env::var("ALPN").unwrap_or_else(|_| "h3".into());
    tls.alpn_protocols = vec![alpn.into_bytes()];
    let mut qcfg = quinn::ClientConfig::new(Arc::new(quinn::crypto::rustls::QuicClientConfig::try_from(tls)?));
    qcfg.initial_dst_cid_provider(Arc::new(|| {
        let mut g = quinn_proto::RandomConnectionIdGenerator::new(8);
        g.generate_cid()
    }));
    let mut endpoint = quinn::Endpoint::client("0.0.0.0:0".parse()?)?;
    endpoint.set_default_client_config(qcfg);
    let connecting = endpoint.connect(addr, ingress_host.as_str())?;
    let conn = tokio::time::timeout(std::time::Duration::from_secs(15), connecting).await??;
    println!("QUIC CONNECTED (RPK)");

    let h3_conn = h3_quinn::Connection::new(conn);
    let mut builder = h3::client::builder();
    builder.send_grease(std::env::var("H3_GREASE").map(|v| v != "0").unwrap_or(true));
    builder.enable_datagram(std::env::var("H3_DGRAM").map(|v| v != "0").unwrap_or(true));
    builder.enable_extended_connect(std::env::var("H3_EXTCONN").map(|v| v != "0").unwrap_or(true));
    let (mut driver, mut tx) = builder.build(h3_conn).await?;
    tokio::spawn(async move {
        let e = driver.wait_idle().await;
        println!("h3 driver done: {e:?}");
    });
    println!("h3 client ready");

    let egress = std::env::var("EXIT_EDGE").unwrap_or_else(|_| "us-pst.exp.fastly-masque.net:2495".into());
    let mut builder = http::Request::builder()
        .method(http::Method::from_bytes(std::env::var("METHOD").unwrap_or_else(|_| "CONNECT".into()).as_bytes()).unwrap())

        .uri(format!("https://{egress}"))
        .header("priority", std::env::var("PRIO").unwrap_or_else(|_| "i".into()))
        .header("protocol", std::env::var("PROTOCOL").unwrap_or_default())
        .header("proxy-authorization", format!("{} token={}", apple_scheme, apple.b64))
        .header("sec-ch-geohash", { let g = std::env::var("GEO").unwrap_or_else(|_| "wx4f".into()); if g == "RAW" { "wx4f".into() } else { format!("\"{g}\"") } })
        .body(());
    let mut http_req = builder.unwrap();
    if std::env::var("PRIO").map(|v| v.is_empty()).unwrap_or(false) {
        http_req.headers_mut().remove("priority");
    }
    if std::env::var("PROTOCOL").map(|v| v.is_empty()).unwrap_or(false) {
        http_req.headers_mut().remove("protocol");
    }
    if let Ok(a2) = std::env::var("AUTH2") {
        if let Some((s2, t2)) = a2.split_once('|') {
            if let Ok(v) = http::HeaderValue::from_str(&format!("{s2} token={t2}")) {
                http_req.headers_mut().insert("proxy-authorization", v);
            }
        }
    }

    if let Some(pr) = std::env::var("PROTOCOL").ok().filter(|v| !v.is_empty()) {
        if pr == "connect-udp" {
            http_req.extensions_mut().insert(h3::ext::Protocol::CONNECT_UDP);
            http_req.headers_mut().remove("protocol");
            // path becomes the udp template
            let tgt = std::env::var("UDP_TARGET").unwrap_or_else(|_| "cp4.cloudflare.com:443".into());
            let path = format!("/.well-known/masque/udp/{}/", tgt);
            *http_req.uri_mut() = format!("https://{}{}", std::env::var("UDP_AUTH").unwrap_or_else(|_| "us-pst.exp.fastly-masque.net".into()), path).parse().unwrap();
        }
    }

    if std::env::var("NO_REQ").is_ok() {
        println!("control+settings only; idling 15s");
        tokio::time::sleep(std::time::Duration::from_secs(15)).await;
        return Ok(());
    }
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
    if let Ok(hello) = std::fs::read(std::env::var("HELLO").unwrap_or_else(|_| "/tmp/tunnel_hello.bin".into())) {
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
