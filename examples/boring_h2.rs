//! Replay the h2 flight over BoringSSL (boring crate) to test the edge's
//! TLS-fingerprint gate with a Chrome/Apple-family ClientHello.
use tokio::io::{AsyncReadExt, AsyncWriteExt};

thread_local! {
    static OVERRIDE_SNI: std::cell::RefCell<Option<String>> = const { std::cell::RefCell::new(None) };
}

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    let go = std::fs::read("/tmp/go.h2dump")?;
    let head = &go[..24 + 33 + 13];
    let block = std::fs::read("/tmp/rs_block.bin")?;
    let mut frame = Vec::new();
    frame.extend_from_slice(&(block.len() as u32).to_be_bytes()[1..4]);
    frame.push(0x01);
    frame.push(0x04);
    frame.extend_from_slice(&1u32.to_be_bytes()[1..4]);
    frame.extend_from_slice(&block);

    let mut builder = boring::ssl::SslConnector::builder(boring::ssl::SslMethod::tls())?;
    builder.set_alpn_protos(b"\x02h2")?;
    builder.set_verify(boring::ssl::SslVerifyMode::NONE);
    builder.set_grease_enabled(false);
    let mut cx = builder.build().configure()?;
    if let Ok(list) = std::fs::read_to_string("/tmp/sni_list.txt") {
        let names: Vec<String> = list.lines().map(|s| s.trim().to_string()).filter(|s| !s.is_empty()).collect();
        if let Some(sni) = names.first().cloned() {
            println!("SNI shim: {sni}");
            // the rotating name is used as the connect domain: into_ssl's
            // set_hostname is the only client-side SNI source in BoringSSL.
            OVERRIDE_SNI.with(|s| s.borrow_mut().replace(sni));
        }
    }
    let domain = OVERRIDE_SNI.with(|s| s.borrow().clone().unwrap_or_else(|| "us-pst.exp.fastly-masque.net".to_string()));
    let tls = tokio_boring::connect(cx, domain.as_str(), {
        let tcp = tokio::net::TcpStream::connect("us-pst.exp.fastly-masque.net:2495").await?;
        tcp.set_nodelay(true).ok();
        tcp
    })
    .await?;
    println!("tls ok, negotiated SNI: {:?}", tls.ssl().servername(boring::ssl::NameType::HOST_NAME));
    let mut tls = tls;
    tls.write_all(head).await?;
    tls.flush().await?;
    tls.write_all(&frame).await?;
    tls.flush().await?;
    println!("flight sent ({} + {} bytes)", head.len(), frame.len());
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
        hex::encode(&got[..got.len().min(160)])
    );
    Ok(())
}
