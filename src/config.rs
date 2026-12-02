//! servers.json (derived from the Private Relay good_config) loader.

use anyhow::{bail, Context, Result};
use serde::Deserialize;

#[derive(Deserialize, Debug)]
pub struct PinTls {
    #[serde(rename = "type")]
    pub kind: String,
    pub spki_b64: String,
}

#[derive(Deserialize, Debug)]
pub struct Server {
    pub kind: u8,
    pub url: String,
    pub vendor: Option<String>,
    pub pin_tls: Option<PinTls>,
    /// string URL or object with "url"
    #[serde(default)]
    pub preferred_path: Option<serde_json::Value>,
}

pub fn load(path: &str) -> Result<Vec<Server>> {
    let raw = std::fs::read(path).with_context(|| format!("config: read {path}"))?;
    let servers: Vec<Server> =
        serde_json::from_slice(&raw).with_context(|| format!("config: parse {path}"))?;
    Ok(servers)
}

/// All entries whose vendor matches `name` exactly (case-insensitive).
pub fn by_vendor<'a>(servers: &'a [Server], vendor: &str) -> Vec<&'a Server> {
    servers
        .iter()
        .filter(|s| {
            s.vendor
                .as_deref()
                .map(|v| v.eq_ignore_ascii_case(vendor))
                .unwrap_or(false)
        })
        .collect()
}

/// host:port from a server URL (defaults :443).
pub fn host_port(srv: &Server) -> Result<String> {
    let u = srv
        .url
        .strip_prefix("https://")
        .with_context(|| format!("url {}: not https", srv.url))?;
    if u.contains(':') {
        Ok(u.to_string())
    } else {
        Ok(format!("{u}:443"))
    }
}

pub fn vendor_list(servers: &[Server]) -> String {
    let mut names: Vec<String> = servers
        .iter()
        .filter_map(|s| s.vendor.clone())
        .collect::<Vec<_>>();
    names.sort();
    names.dedup();
    names.join(", ")
}

/// SPKI pin from a server entry, base64 decoded (std or url, padded or not).
pub fn pin_spki(srv: &Server) -> Result<Option<Vec<u8>>> {
    let Some(pin) = &srv.pin_tls else {
        return Ok(None);
    };
    if pin.spki_b64.is_empty() {
        return Ok(None);
    }
    if pin.kind != "ec-secp256r1" && pin.kind != "rsa-2048" {
        bail!("pin type {} unsupported", pin.kind);
    }
    let d = decode_b64(&pin.spki_b64).context("pin: decode spki")?;
    Ok(Some(d))
}

pub fn decode_b64(s: &str) -> Result<Vec<u8>> {
    use base64::Engine;
    if s.contains(['+', '/']) {
        Ok(base64::engine::general_purpose::STANDARD.decode(s.trim_end_matches('='))?)
    } else {
        Ok(base64::engine::general_purpose::URL_SAFE.decode(s.trim_end_matches('='))?)
    }
}
