//! Sanity check: plain TLS 1.3 + webpki verifier + HTTP GET against a public site.
use std::sync::Arc;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio_rustls::TlsConnector;

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let cfg = relayd_tls_cfg(provider)?;
    let connector = TlsConnector::from(Arc::new(cfg));
    let tcp = tokio::net::TcpStream::connect("example.com:443").await?;
    let name = rustls::pki_types::ServerName::try_from("example.com".to_string())?;
    let mut tls = connector.connect(name, tcp).await?;
    println!("handshake done, alpn={:?}", tls.get_ref().1.alpn_protocol());
    tls.write_all(b"GET / HTTP/1.1\r\nHost: example.com\r\nConnection: close\r\n\r\n")
        .await?;
    tls.flush().await?;
    let mut buf = Vec::new();
    let n = tls.read_to_end(&mut buf).await?;
    println!("read {n} bytes");
    Ok(())
}

fn relayd_tls_cfg(
    provider: Arc<rustls::crypto::CryptoProvider>,
) -> anyhow::Result<rustls::ClientConfig> {
    if std::env::var("PIN").is_ok() {
        return pin::config(provider);
    }
    let mut roots = rustls::RootCertStore::empty();
    roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
    let verifier = rustls::client::WebPkiServerVerifier::builder_with_provider(
        Arc::new(roots),
        provider.clone(),
    )
    .build()?;
    Ok(
        rustls::ClientConfig::builder_with_provider(provider.clone())
            .with_protocol_versions(&[&rustls::version::TLS13])?
            .dangerous()
            .with_custom_certificate_verifier(verifier)
            .with_no_client_auth(),
    )
}
