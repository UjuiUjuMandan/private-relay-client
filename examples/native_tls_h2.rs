//! Replay the h2 flight over Apple's native TLS (Security.framework) to test
//! whether the relay edge gates on the TLS client stack fingerprint.
use tokio::io::{AsyncReadExt, AsyncWriteExt};

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    // flight: preface + settings + winupd + headers (from the current binary's
    // token bundle, Go-style block)
    let go = std::fs::read("/tmp/go.h2dump")?;
    let head = &go[..24 + 33 + 13];
    let block = std::fs::read("/tmp/rs_block.bin")?;
    let mut frame = Vec::new();
    frame.extend_from_slice(&(block.len() as u32).to_be_bytes()[1..4]);
    frame.push(0x01);
    frame.push(0x04);
    frame.extend_from_slice(&1u32.to_be_bytes()[1..4]);
    frame.extend_from_slice(&block);

    let cx = native_tls::TlsConnector::builder()
        .danger_accept_invalid_certs(true)
        .build()?;
    let cx = tokio_native_tls::TlsConnector::from(cx);
    let tcp = tokio::net::TcpStream::connect("us-pst.exp.fastly-masque.net:2495").await?;
    tcp.set_nodelay(true).ok();
    let mut tls = cx.connect("us-pst.exp.fastly-masque.net", tcp).await?;
    println!("tls ok");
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
