//! TLS configs: relay-edge verification (SPKI pin + TOFU, matching the
//! archived Go client) and RFC 7250 raw-public-key mode for the Apple
//! ingress / Cloudflare cp* edges.

use std::sync::Arc;

use anyhow::{Context, Result};
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::client::{ResolvesClientCert, WebPkiServerVerifier};
use rustls::crypto::{verify_tls12_signature, verify_tls13_signature, CryptoProvider};
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use rustls::{ClientConfig, DigitallySignedStruct, Error as TlsError, SignatureScheme};
use sha2::{Digest, Sha256};

/// Server cert verifier for relay edges: accept the pinned SPKI, else TOFU
/// (log the presented SPKI hash and accept) — identical to the Go client's
/// `tlsConfigForPin`. RPK servers present their SPKI as the sole "certificate".
#[derive(Debug)]
pub struct PinVerifier {
    pin: Option<Vec<u8>>, // raw SPKI DER expected
    provider: Arc<CryptoProvider>,
}

impl PinVerifier {
    pub fn new(pin: Option<Vec<u8>>, provider: Arc<CryptoProvider>) -> Arc<Self> {
        Arc::new(Self { pin, provider })
    }

    fn check(&self, der: &CertificateDer<'_>) -> Result<(), TlsError> {
        let spki = spki_of(der);
        if let Some(want) = &self.pin {
            if spki.as_slice() == want.as_slice() {
                return Ok(());
            }
        }
        let h: [u8; 8] = Sha256::digest(&spki).as_slice()[..8].try_into().unwrap();
        log::warn!(
            "tls: TOFU pin-mismatch: {}-byte SPKI sha256 {}",
            spki.len(),
            hex::encode(h)
        );
        Ok(())
    }
}

impl ServerCertVerifier for PinVerifier {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp: &[u8],
        _now: UnixTime,
    ) -> Result<ServerCertVerified, TlsError> {
        self.check(end_entity)?;
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, TlsError> {
        verify_tls12_signature(
            message,
            cert,
            dss,
            &self.provider.signature_verification_algorithms,
        )
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, TlsError> {
        verify_tls13_signature(
            message,
            cert,
            dss,
            &self.provider.signature_verification_algorithms,
        )
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.provider
            .signature_verification_algorithms
            .supported_schemes()
    }
}

/// Extract the SubjectPublicKeyInfo DER from a certificate or RPK blob.
/// For an X.509 leaf we re-encode the SPKI; for an RFC 7250 RPK the wire
/// bytes ARE the SPKI already.
pub fn spki_of(der: &CertificateDer<'_>) -> Vec<u8> {
    // RPK: the CertificateEntry carries the raw SubjectPublicKeyInfo.
    // X.509: parse minimally for the SPKI offset.
    if let Some(spki) = x509_spki(der.as_ref()) {
        return spki;
    }
    der.as_ref().to_vec()
}

/// Minimal DER walk to the TBSCertificate.subjectPublicKeyInfo.
fn x509_spki(cert: &[u8]) -> Option<Vec<u8>> {
    fn tlv(buf: &[u8]) -> Option<(usize, usize, usize)> {
        if buf.len() < 2 {
            return None;
        }
        let tag = buf[0] as usize;
        let mut idx = 1;
        let mut len = buf[idx] as usize;
        idx += 1;
        if len & 0x80 != 0 {
            let n = len & 0x7f;
            if n == 0 || n > 4 || buf.len() < idx + n {
                return None;
            }
            len = 0;
            for i in 0..n {
                len = (len << 8) | buf[idx + i] as usize;
            }
            idx += n;
        }
        Some((tag, idx, len))
    }

    // Certificate ::= SEQUENCE { tbsCertificate, signatureAlgorithm, ... }
    let (_, cert_off, cert_len) = tlv(cert)?;
    if cert_off + cert_len > cert.len() {
        return None;
    }
    let tbs = &cert[cert_off..cert_off + cert_len];
    let (_, tbs_off, tbs_len) = tlv(tbs)?;
    if tbs_off + tbs_len > tbs.len() {
        return None;
    }
    let mut p = &tbs[tbs_off..tbs_off + tbs_len];
    // TBSCertificate ::= SEQUENCE {
    //   version [0] EXPLICIT OPTIONAL,
    //   serialNumber INTEGER,
    //   signature AlgorithmIdentifier,
    //   issuer Name,
    //   validity Validity,
    //   subject Name,
    //   subjectPublicKeyInfo SubjectPublicKeyInfo, ... }
    let (tag, off, len) = tlv(p)?;
    if tag == 0xa0 {
        p = &p[off + len..]; // skip version
    }
    // serialNumber
    let (_, off, len) = tlv(p)?;
    p = &p[off + len..];
    // signature AlgorithmIdentifier
    let (_, off, len) = tlv(p)?;
    p = &p[off + len..];
    // issuer
    let (_, off, len) = tlv(p)?;
    p = &p[off + len..];
    // validity
    let (_, off, len) = tlv(p)?;
    p = &p[off + len..];
    // subject
    let (_, off, len) = tlv(p)?;
    p = &p[off + len..];
    // subjectPublicKeyInfo SEQUENCE
    let (_, off, len) = tlv(p)?;
    if off + len > p.len() {
        return None;
    }
    Some(p[off..off + len].to_vec())
}

/// Client config for a plain-TLS relay edge (SPKI pin + TOFU).
pub fn relay_config(pin: Option<Vec<u8>>, provider: Arc<CryptoProvider>) -> Result<ClientConfig> {
    // offer ONLY AES-128-GCM first (Go's negotiated choice) — the edge was
    // observed completing tunnels negotiated with AES-128
    let mut prov = (*provider).clone();
    prov.cipher_suites.retain(|s| {
        matches!(s, rustls::SupportedCipherSuite::Tls13(t)
            if t.common.suite == rustls::CipherSuite::TLS13_AES_128_GCM_SHA256)
            || matches!(s, rustls::SupportedCipherSuite::Tls12(_))
    });
    let cfg = rustls::ClientConfig::builder_with_provider(Arc::new(prov))
        .with_protocol_versions(&[&rustls::version::TLS13, &rustls::version::TLS12])?
        .dangerous()
        .with_custom_certificate_verifier(PinVerifier::new(pin, provider))
        .with_no_client_auth();
    let mut cfg = cfg;
    cfg.resumption = rustls::client::Resumption::disabled();
    cfg.alpn_protocols = vec![b"h2".to_vec()];
    Ok(cfg)
}

/// Verifier that accepts ANY server cert (TOFU, no pin) — used for RPK edges
/// where the pin comparison happens on the raw SPKI.

/// Verifier that accepts standard-web PKI (inner TLS probe to origins).
pub fn webpki_config(provider: Arc<CryptoProvider>) -> Result<ClientConfig> {
    let mut roots = rustls::RootCertStore::empty();
    roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
    let verifier = WebPkiServerVerifier::builder_with_provider(Arc::new(roots), provider.clone())
        .build()
        .context("webpki verifier")?;
    Ok(ClientConfig::builder_with_provider(provider.clone())
        .with_protocol_versions(&[&rustls::version::TLS13])?
        .dangerous()
        .with_custom_certificate_verifier(verifier)
        .with_no_client_auth())
}

/// Client resolver that OFFERS the RFC 7250 rpk extension (so RPK-only
/// servers like the Apple ingress respond) while sending no client cert.
#[derive(Debug)]
pub struct OfferRpk;

impl ResolvesClientCert for OfferRpk {
    fn resolve(
        &self,
        _root_hint_subjects: &[&[u8]],
        _sigschemes: &[rustls::SignatureScheme],
    ) -> Option<Arc<rustls::sign::CertifiedKey>> {
        None // no client authentication
    }
    fn only_raw_public_keys(&self) -> bool {
        true
    }
    fn has_certs(&self) -> bool {
        true
    }
}

/// Client config that offers the rpk extension and TOFUs the server RPK.
pub fn rpk_config(pin: Option<Vec<u8>>, provider: Arc<CryptoProvider>) -> Result<ClientConfig> {
    let cfg = ClientConfig::builder_with_provider(provider.clone())
        .with_protocol_versions(&[&rustls::version::TLS13])?
        .dangerous()
        .with_custom_certificate_verifier(PinVerifier::new(pin, provider.clone()))
        .with_client_cert_resolver(Arc::new(OfferRpk));
    let mut cfg = cfg;
    cfg.alpn_protocols = vec![b"h2".to_vec(), b"h3".to_vec()];
    Ok(cfg)
}
