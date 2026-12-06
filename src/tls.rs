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

/// Verify relay SPKI pins, with a legacy TOFU mode for bundle-only callers.
/// RPK servers present their SPKI as the sole "certificate".
#[derive(Debug)]
pub struct PinVerifier {
    pins: Vec<Vec<u8>>, // raw SPKI DER allowed for this relay
    provider: Arc<CryptoProvider>,
    want_rpk: bool, // accept/expect the server's RFC 7250 raw public key
    require_pin: bool,
}

impl PinVerifier {
    pub fn new(pin: Option<Vec<u8>>, provider: Arc<CryptoProvider>) -> Arc<Self> {
        Self::with_pins(pin.into_iter().collect(), provider, false, false)
    }

    pub fn new_rpk(pin: Option<Vec<u8>>, provider: Arc<CryptoProvider>) -> Arc<Self> {
        Self::with_pins(pin.into_iter().collect(), provider, true, false)
    }

    fn with_pins(
        pins: Vec<Vec<u8>>, provider: Arc<CryptoProvider>, want_rpk: bool, require_pin: bool,
    ) -> Arc<Self> {
        Arc::new(Self { pins, provider, want_rpk, require_pin })
    }

    /// A bare RPK is `SEQUENCE { AlgorithmIdentifier, BIT STRING }` (two
    /// top-level TLVs); an X.509 leaf has three (tbs, sigAlg, sigValue).
    fn is_rpk(&self, der: &[u8]) -> bool {
        if der.first() != Some(&0x30) {
            return false;
        }
        let (i, len) = match der_len(der, 1) {
            Some(v) => v,
            None => return false,
        };
        let inner = &der[i..i + len];
        let mut j = 0usize;
        let mut count = 0usize;
        while j < inner.len() {
            match der_len(inner, j) {
                Some((ni, nl)) => {
                    count += 1;
                    j = ni + nl;
                }
                None => break,
            }
        }
        count == 2
    }

    fn verify_rpk_signature(
        &self,
        message: &[u8],
        spki: &[u8],
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, TlsError> {
        use boring::hash::MessageDigest;
        use boring::pkey::PKey;
        let pkey = PKey::public_key_from_der(spki).map_err(|e| TlsError::General(e.to_string()))?;
        let sig: &[u8] = dss.signature();
        let one_shot = match dss.scheme {
            SignatureScheme::ED25519 => Some(()),
            _ => None,
        };
        if one_shot.is_some() {
            let ok = boring::sign::Verifier::new_without_digest(&pkey)
                .and_then(|mut v| v.verify_oneshot(sig, message))
                .map_err(|e| TlsError::General(e.to_string()))?;
            return if ok {
                Ok(HandshakeSignatureValid::assertion())
            } else {
                Err(TlsError::General("rpk ed25519 verify failed".into()))
            };
        }
        let md = match dss.scheme {
            SignatureScheme::ECDSA_NISTP256_SHA256
            | SignatureScheme::RSA_PSS_SHA256
            | SignatureScheme::RSA_PKCS1_SHA256 => MessageDigest::sha256(),
            SignatureScheme::ECDSA_NISTP384_SHA384 | SignatureScheme::RSA_PSS_SHA384 => {
                MessageDigest::sha384()
            }
            SignatureScheme::ECDSA_NISTP521_SHA512 | SignatureScheme::RSA_PSS_SHA512 => {
                MessageDigest::sha512()
            }
            _ => return Err(TlsError::General("unsupported rpk sig scheme".into())),
        };
        let mut v =
            boring::sign::Verifier::new(md, &pkey).map_err(|e| TlsError::General(e.to_string()))?;
        v.update(message)
            .map_err(|e| TlsError::General(e.to_string()))?;
        let ok = v
            .verify(sig)
            .map_err(|e| TlsError::General(e.to_string()))?;
        if ok {
            Ok(HandshakeSignatureValid::assertion())
        } else {
            Err(TlsError::General("rpk signature verify failed".into()))
        }
    }

    fn check(&self, der: &CertificateDer<'_>) -> Result<(), TlsError> {
        let spki = spki_of(der);
        if self.pins.contains(&spki) {
            return Ok(());
        }
        if self.require_pin {
            return Err(TlsError::General("relay TLS SPKI pin mismatch".into()));
        }
        let h: [u8; 8] = Sha256::digest(&spki).as_slice()[..8].try_into().unwrap();
        log::warn!(
            "tls: TOFU without a matching pin: accepting {}-byte SPKI sha256 {}",
            spki.len(),
            hex::encode(h)
        );
        Ok(())
    }
}

impl ServerCertVerifier for PinVerifier {
    fn requires_raw_public_keys(&self) -> bool {
        self.want_rpk
    }

    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp: &[u8],
        _now: UnixTime,
    ) -> Result<ServerCertVerified, TlsError> {
        log::debug!(
            "verify_server_cert: end_entity {}B, intermediates {}, head {:x}",
            end_entity.as_ref().len(),
            intermediates.len(),
            end_entity.as_ref().first().copied().unwrap_or(0)
        );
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
        // RFC 7250: with server_certificate_type=RawPublicKey the "cert" is a
        // bare SubjectPublicKeyInfo, not an X.509 leaf — rustls's provider
        // helper would parse it as X.509 (BadEncoding). Verify the transcript
        // signature against the raw key ourselves.
        if self.is_rpk(cert.as_ref()) {
            return self.verify_rpk_signature(message, cert.as_ref(), dss);
        }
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
    Some(p[..off + len].to_vec())
}

/// Client config for a plain-TLS relay edge (SPKI pin + TOFU).
pub fn relay_config(pin: Option<Vec<u8>>, provider: Arc<CryptoProvider>) -> Result<ClientConfig> {
    relay_config_with_pins(pin.into_iter().collect(), provider, false)
}

pub(crate) fn relay_config_with_pins(
    pins: Vec<Vec<u8>>, provider: Arc<CryptoProvider>, require_pin: bool,
) -> Result<ClientConfig> {
    // The certificate verifier and empty client resolver select the plain
    // certificate hello for this connection. Leave other connections' RPK
    // negotiation alone, including the next ingress dial in a chain.
    // offer ONLY AES-128-GCM first (Go's negotiated choice) — the edge was
    // observed completing tunnels negotiated with AES-128
    let mut prov = (*provider).clone();
    // Go's hello cipher order: TLS1.2 ECDHE suites first, then the TLS1.3 ones
    let go_order = [
        rustls::CipherSuite::TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256,
        rustls::CipherSuite::TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256,
        rustls::CipherSuite::TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384,
        rustls::CipherSuite::TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384,
        rustls::CipherSuite::TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256,
        rustls::CipherSuite::TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256,
        rustls::CipherSuite::TLS13_AES_128_GCM_SHA256,
        rustls::CipherSuite::TLS13_AES_256_GCM_SHA384,
        rustls::CipherSuite::TLS13_CHACHA20_POLY1305_SHA256,
    ];
    let mut suites: Vec<rustls::SupportedCipherSuite> = Vec::new();
    for want in go_order {
        if let Some(s) = prov.cipher_suites.iter().find(|s| match s {
            rustls::SupportedCipherSuite::Tls13(t) => t.common.suite == want,
            rustls::SupportedCipherSuite::Tls12(t) => t.common.suite == want,
        }) {
            suites.push(*s);
        }
    }
    prov.cipher_suites = suites;
    let cfg = rustls::ClientConfig::builder_with_provider(Arc::new(prov))
        .with_protocol_versions(&[&rustls::version::TLS13, &rustls::version::TLS12])?
        .dangerous()
        .with_custom_certificate_verifier(PinVerifier::with_pins(pins, provider, false, require_pin))
        .with_no_client_auth();
    let mut cfg = cfg;
    cfg.resumption = rustls::client::Resumption::disabled();
    cfg.alpn_protocols = vec![b"h2".to_vec()];
    if std::env::var("SSLKEYLOGFILE").is_ok() {
        cfg.key_log = Arc::new(rustls::KeyLogFile::new());
    }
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
    // false: we must NOT advertise client_certificate_types=RPK without
    // actually having an RPK identity — the ingress rejects that mix
    // (IncorrectCertificateTypeExtension). We only accept the server's RPK,
    // driven by PinVerifier::requires_raw_public_keys().
    fn only_raw_public_keys(&self) -> bool {
        false
    }
    fn has_certs(&self) -> bool {
        false
    }
}

/// Client config that offers the rpk extension and TOFUs the server RPK.
pub fn rpk_config(pin: Option<Vec<u8>>, provider: Arc<CryptoProvider>) -> Result<ClientConfig> {
    rpk_config_with_pins(pin.into_iter().collect(), provider, false)
}

pub(crate) fn rpk_config_with_pins(
    pins: Vec<Vec<u8>>, provider: Arc<CryptoProvider>, require_pin: bool,
) -> Result<ClientConfig> {
    let cfg = ClientConfig::builder_with_provider(provider.clone())
        .with_protocol_versions(&[&rustls::version::TLS13])?
        .dangerous()
        .with_custom_certificate_verifier(PinVerifier::with_pins(pins, provider.clone(), true, require_pin))
        .with_client_cert_resolver(Arc::new(OfferRpk));
    let mut cfg = cfg;
    cfg.alpn_protocols = vec![b"h2".to_vec(), b"h3".to_vec()];
    Ok(cfg)
}

/// Read a DER TLV at `pos`: returns (body_pos, body_len).
fn der_len(buf: &[u8], pos: usize) -> Option<(usize, usize)> {
    if pos + 2 > buf.len() {
        return None;
    }
    let mut i = pos + 1;
    let mut len = buf[i] as usize;
    i += 1;
    if len & 0x80 != 0 {
        let n = len & 0x7f;
        if n == 0 || n > 4 || i + n > buf.len() {
            return None;
        }
        len = 0;
        for k in 0..n {
            len = (len << 8) | buf[i + k] as usize;
        }
        i += n;
    }
    if i + len > buf.len() {
        return None;
    }
    Some((i, len))
}

#[cfg(test)]
#[test]
fn pinned_mode_accepts_rotation_and_rejects_mismatches() {
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let verifier = PinVerifier::with_pins(vec![vec![1], vec![2]], provider, true, true);
    assert!(verifier.check(&CertificateDer::from(vec![2])).is_ok());
    assert!(verifier.check(&CertificateDer::from(vec![3])).is_err());
}

#[cfg(test)]
#[test]
fn x509_pin_includes_the_spki_sequence_wrapper() {
    // Minimal DER structure for exercising extraction only. This is not a real certificate.
    let spki = [0x30, 0x03, 0x03, 0x01, 0x00];
    let mut der = vec![0x30, 0x12, 0x30, 0x10, 0x02, 0x01, 0x01];
    der.extend([0x30, 0x00, 0x30, 0x00, 0x30, 0x00, 0x30, 0x00]);
    der.extend(spki);
    assert_eq!(spki_of(&CertificateDer::from(der)), spki);
}
