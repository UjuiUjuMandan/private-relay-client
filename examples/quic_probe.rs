//! Minimal QUIC handshake probe: print the exact connection-close from the edge.
use std::sync::Arc;
use quinn_proto::ConnectionIdGenerator as _;
use quinn_proto as quinn_proto;
#[tokio::main]
async fn main() -> anyhow::Result<()> {
    let ip = std::env::var("IP").unwrap_or_else(|_| "162.159.194.61".into());
    let port: u16 = std::env::var("PORT").unwrap_or_else(|_| "443".into()).parse()?;
    let sni = std::env::var("SNI").unwrap_or_else(|_| "cp4.cloudflare.com".into());

    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let mut tls = if std::env::var("NO_RPK").is_ok() {
        let mut c = rustls::ClientConfig::builder_with_provider(provider.clone())
            .with_protocol_versions(&[&rustls::version::TLS13])?
            .dangerous()
            .with_custom_certificate_verifier(relayd::tls::PinVerifier::new(None, provider.clone()))
            .with_no_client_auth();
        c.alpn_protocols = vec![b"h3".to_vec()];
        c
    } else {
        let mut c = relayd::tls::rpk_config(None, provider.clone())?;
        c.alpn_protocols = vec![b"h3".to_vec()];
        c
    };
    let mut qcfg = quinn::ClientConfig::new(Arc::new(quinn::crypto::rustls::QuicClientConfig::try_from(tls)?));
    // DCID of the Initial — keep it 8 bytes like aioquic (some CDNs filter 20B ones).
    qcfg.initial_dst_cid_provider(Arc::new(|| {
        let mut g = quinn_proto::RandomConnectionIdGenerator::new(8);
        g.generate_cid()
    }));
    // Some CDNs drop hellos with 20-byte source CIDs — use 8 like aioquic.
    let mut ep_cfg = quinn::EndpointConfig::default();
    ep_cfg.cid_generator(|| Box::new(quinn_proto::RandomConnectionIdGenerator::new(8)));
    let socket = std::net::UdpSocket::bind("0.0.0.0:0")?;
    let mut endpoint = quinn::Endpoint::new(
        ep_cfg,
        None,
        socket,
        Arc::new(quinn::TokioRuntime),
    )?;
    endpoint.set_default_client_config(qcfg);
    let addr = format!("{ip}:{port}").parse()?;
    let connecting = endpoint.connect(addr, sni.as_str())?;
    let conn = tokio::time::timeout(std::time::Duration::from_secs(15), connecting).await??;
    println!("QUIC CONNECTED to {ip}:{port} ({sni})");
    Ok(())
}
