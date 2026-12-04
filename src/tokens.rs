//! tokens/bundle.json loader — the blob stores harvested from the NSP
//! token Keychain stores (build_mint_bundle.py) or mint capture.

use anyhow::{bail, Context, Result};
use base64::Engine;
use serde::Deserialize;

#[derive(Deserialize, Debug, Clone)]
pub struct MintToken {
    pub blobs: Vec<String>,
    #[serde(default)]
    pub exp_apple_epoch: Option<u64>,
}

#[derive(Deserialize, Debug, Clone)]
pub struct Store {
    pub acct: String,
    pub label: Option<String>,
    pub tokens: Vec<MintToken>,
    #[serde(flatten)]
    pub extra: Option<serde_json::Value>,
}

#[derive(Deserialize, Debug, Clone)]
pub struct Bundle {
    pub exported: Option<serde_json::Value>,
    pub stores: Vec<Store>,
    pub version: Option<serde_json::Value>,
}

#[derive(Debug, Clone)]
pub struct Blob {
    pub vendor: String,
    pub b64: String,
    pub key_id: [u8; 8],
    pub lead: u8,
    pub expires: Option<i64>,
}

impl Bundle {
    pub fn load(path: &str) -> Result<Self> {
        let raw = std::fs::read(path).with_context(|| format!("bundle: read {path}"))?;
        let b: Bundle =
            serde_json::from_slice(&raw).with_context(|| format!("bundle: parse {path}"))?;
        Ok(b)
    }

    /// All tokens flattened; `vendor` = the store acct.
    pub fn all(&self) -> Vec<Blob> {
        let mut out = Vec::new();
        for s in &self.stores {
            for t in &s.tokens {
                for b in &t.blobs {
                    if let Ok(Some(blob)) = parse_blob(&s.acct, b) {
                        out.push(blob);
                    }
                }
            }
        }
        out
    }
}

/// Decode + sanity-parse one token blob: [lead byte, keyID(8), ...].
fn parse_blob(vendor: &str, b64: &str) -> Result<Option<Blob>> {
    let raw = base64::engine::general_purpose::URL_SAFE
        .decode(b64.trim_end_matches('='))
        .unwrap_or_else(|_| {
            base64::engine::general_purpose::STANDARD
                .decode(b64.trim_end_matches('=').to_owned())
                .unwrap_or_default()
        });
    if raw.len() < 9 {
        return Ok(None);
    }
    let lead = raw[0];
    let mut key_id = [0u8; 8];
    key_id.copy_from_slice(&raw[1..9]);
    Ok(Some(Blob {
        vendor: vendor.to_string(),
        b64: b64.to_string(),
        key_id,
        lead,
        expires: None,
    }))
}

/// Best (freshest-lead / arbitrary but stable) token for a vendor; exact name match.
pub fn best_for<'a>(blobs: &'a [Blob], vendor: &str) -> Result<&'a Blob> {
    let mut best: Option<&Blob> = None;
    for b in blobs
        .iter()
        .filter(|b| b.vendor.eq_ignore_ascii_case(vendor))
    {
        match best {
            Some(cur) if cur.b64.len() >= b.b64.len() => {}
            _ => best = Some(b),
        }
    }
    match best {
        Some(b) => Ok(b),
        None => {
            let have: std::collections::BTreeSet<String> =
                blobs.iter().map(|b| b.vendor.clone()).collect();
            bail!(
                "no tokens for vendor {vendor:?} (bundle has {} tokens for: {})",
                blobs.len(),
                have.into_iter().collect::<Vec<_>>().join(", ")
            )
        }
    }
}
