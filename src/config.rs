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
    #[serde(default)]
    pub alternate_tls_pins: Vec<PinTls>,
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
    Ok(pins_spki(srv)?.into_iter().next())
}

pub fn pins_spki(srv: &Server) -> Result<Vec<Vec<u8>>> {
    srv.pin_tls.iter().chain(&srv.alternate_tls_pins)
        .filter(|pin| !pin.spki_b64.is_empty())
        .map(|pin| {
            if pin.kind != "ec-secp256r1" && pin.kind != "rsa-2048" {
                bail!("pin type {} unsupported", pin.kind);
            }
            decode_b64(&pin.spki_b64).context("pin: decode spki")
        })
        .collect()
}

pub fn decode_b64(s: &str) -> Result<Vec<u8>> {
    use base64::engine::general_purpose::{STANDARD, STANDARD_NO_PAD, URL_SAFE, URL_SAFE_NO_PAD};
    use base64::Engine;
    Ok(STANDARD.decode(s)
        .or_else(|_| STANDARD_NO_PAD.decode(s))
        .or_else(|_| URL_SAFE.decode(s))
        .or_else(|_| URL_SAFE_NO_PAD.decode(s))?)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn accepts_padded_and_unpadded_standard_or_url_safe_pins() {
        for encoded in ["+/8=", "+/8", "-_8=", "-_8"] {
            assert_eq!(decode_b64(encoded).unwrap(), [0xfb, 0xff]);
        }
    }

    #[test]
    fn reads_legacy_and_rotated_pins() {
        let mut json = serde_json::json!({"kind": 2, "url": "https://example.test:443", "vendor": "CloudFlare",
            "pin_tls": {"type": "ec-secp256r1", "spki_b64": "AQ=="}});
        let legacy = serde_json::from_value(json.clone()).unwrap();
        assert_eq!(pins_spki(&legacy).unwrap(), vec![vec![1]]);
        json["alternate_tls_pins"] = serde_json::json!([{"type": "ec-secp256r1", "spki_b64": "Ag=="}]);
        let rotated = serde_json::from_value(json).unwrap();
        assert_eq!(pins_spki(&rotated).unwrap(), vec![vec![1], vec![2]]);
    }
}
