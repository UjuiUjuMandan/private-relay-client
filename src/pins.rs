//! Relay-edge TLS pin refresh from Apple's signed config.
//!
//! The RPK edges (cp*.cloudflare.com, mask.icloud.com, …) have no CA
//! identity — the SPKI pin is the only authentication anchor — and
//! Apple rotates those keys. The native client never goes stale
//! because the pins ride inside the *signed* config it refetches;
//! `servers.json` is a frozen snapshot of that document, so a rotation
//! leaves every dial TOFU-warned (or strict-failed in Keychain mode).
//!
//! This module re-fetches the signed config through relayd's own
//! SOCKS listener (curl validates mask-api's normal X.509 chain
//! end-to-end; the wrapper carries an ECDSA signature over the
//! config protobuf — checked by `goodconfig::split`), walks the
//! protobuf for edge entries, and adopts the fresh `pin_tls` SPKIs
//! into `servers.json`. Pool rebuild (live edges + restarts) is left
//! to the caller.
//!
//! Adoptions are refused for degenerate responses: a region-locked
//! stub config carries (almost) no egress entries, and adopting it
//! would wipe the pin set.

use std::collections::HashMap;
use std::path::Path;

use anyhow::{bail, Context, Result};
use serde_json::{json, Map, Value};
use sha2::{Digest, Sha256};

/// Fewer edges than this in the fetched config = stub/region-locked
/// response: refuse to touch the pin set.
const MIN_EDGES: usize = 5;

pub struct Report {
    pub edges: usize,
    pub rotations: usize,
    pub added: usize,
}

impl Report {
    pub fn changed(&self) -> usize {
        self.rotations + self.added
    }
}

#[derive(Debug)]
pub struct FreshEdge {
    pub kind: Option<usize>,
    pub url: String,
    pub vendor: Option<String>,
    /// SPKI DER blobs (validated: EC P-256 or RSA-2048 key type).
    pub pins: Vec<Vec<u8>>,
    pub token_key: Option<Vec<u8>>,
    pub protocol: Option<String>,
    pub preferred_path: Option<String>,
}

/// Fetch the signed config through relayd's own SOCKS listener,
/// verify the wrapper signature, walk the edges, and merge the pins
/// into `servers_path`. Blocking (curl + openssl); call from
/// `spawn_blocking`.
pub fn fetch_and_apply(listen: &str, servers_path: &str) -> Result<Report> {
    let body = crate::goodconfig::fetch_to(listen, "/tmp/pins_body.bin")
        .context("pins: config fetch")?;
    let ok = crate::goodconfig::split(&body).context("pins: signed-config verify")?;
    let mut fresh = Vec::new();
    walk(&ok.cfg, &mut fresh);
    apply(servers_path, &fresh)
}

/// Merge fresh edges into servers.json (in place, atomic write).
/// Returns the change report; nothing is written when nothing changed.
pub fn apply(servers_path: &str, fresh: &[FreshEdge]) -> Result<Report> {
    if fresh.len() < MIN_EDGES {
        bail!(
            "pins: config carries only {} edges (region-locked stub?) — keeping existing pins",
            fresh.len()
        );
    }
    let root: Value = match std::fs::read_to_string(servers_path) {
        Ok(raw) => serde_json::from_str(&raw)
            .with_context(|| format!("pins: parse {servers_path}"))?,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Value::Array(Vec::new()),
        Err(e) => return Err(e).context("pins: read servers.json"),
    };
    let mut arr = match root {
        Value::Array(a) => a,
        _ => bail!("pins: {servers_path} is not a JSON array"),
    };

    // index existing entries by exact URL and by host:port
    let mut by_url: HashMap<String, usize> = HashMap::new();
    let mut by_host: HashMap<String, usize> = HashMap::new();
    for (i, e) in arr.iter().enumerate() {
        if let Some(u) = e.get("url").and_then(Value::as_str) {
            by_url.entry(u.to_string()).or_insert(i);
            by_host.entry(host_of_url(u)).or_insert(i);
        }
    }

    let mut rotations = 0usize;
    let mut added = 0usize;
    for edge in fresh {
        if edge.pins.is_empty() {
            continue; // no usable pin — leave the existing entry alone
        }
        let hit = by_url
            .get(&edge.url)
            .copied()
            .or_else(|| by_host.get(&host_of_url(&edge.url)).copied());
        match hit {
            Some(i) => {
                let obj = arr[i].as_object_mut().context("pins: entry not an object")?;
                let old = existing_pins(obj);
                if old != edge.pins {
                    let host = host_of_url(&edge.url);
                    log::warn!(
                        "pins: {host} SPKI {} → {} (rotated; adopting signed-config pin)",
                        hash8(old.first().map(|p| p.as_slice()).unwrap_or(&[])),
                        hash8(&edge.pins[0])
                    );
                    let pins_json: Vec<Value> = edge
                        .pins
                        .iter()
                        .map(|p| pin_json(p))
                        .collect();
                    obj.insert("pin_tls".into(), pins_json[0].clone());
                    obj.insert(
                        "alternate_tls_pins".into(),
                        Value::Array(pins_json[1..].to_vec()),
                    );
                    rotations += 1;
                }
            }
            None => {
                let mut obj = Map::new();
                obj.insert("kind".into(), json!(u8::try_from(edge.kind.unwrap_or(2)).unwrap_or(2)));
                obj.insert("url".into(), json!(edge.url));
                if let Some(v) = &edge.vendor {
                    obj.insert("vendor".into(), json!(v));
                }
                obj.insert("pin_tls".into(), pin_json(&edge.pins[0]));
                obj.insert(
                    "alternate_tls_pins".into(),
                    Value::Array(edge.pins[1..].iter().map(|p| pin_json(p)).collect()),
                );
                if let Some(k) = &edge.token_key {
                    if let Some(kind) = spki_kind(k) {
                        obj.insert("token_key".into(), json!({"type": kind, "spki_b64": b64(k)}));
                    }
                }
                if let Some(p) = &edge.protocol {
                    obj.insert("protocol".into(), json!(p));
                }
                if let Some(p) = &edge.preferred_path {
                    obj.insert("preferred_path".into(), json!(p));
                }
                log::info!("pins: new edge {} added from signed config", edge.url);
                by_url.insert(edge.url.clone(), arr.len());
                by_host.insert(host_of_url(&edge.url), arr.len());
                arr.push(Value::Object(obj));
                added += 1;
            }
        }
    }

    let report = Report { edges: fresh.len(), rotations, added };
    if report.changed() > 0 {
        let tmp = format!("{servers_path}.pins.tmp");
        let body = serde_json::to_string_pretty(&Value::Array(arr.clone()))? + "\n";
        std::fs::write(&tmp, body).context("pins: write tmp")?;
        std::fs::rename(&tmp, servers_path).context("pins: swap servers.json")?;
    }
    Ok(report)
}

// ---- protobuf walk (mirrors tools/fetch_config.py walk_servers) ----

enum FV<'a> {
    V(usize),
    B(&'a [u8]),
}fn fields(b: &[u8]) -> Result<Vec<(usize, FV<'_>)>> {
    let (mut i, mut out) = (0usize, Vec::new());
    while i < b.len() {
        let (k, ni) = rvarint(b, i)?;
        i = ni;
        let (f, wt) = (k >> 3, k & 7);
        match wt {
            0 => {
                let (v, ni) = rvarint(b, i)?;
                i = ni;
                out.push((f, FV::V(v)));
            }
            1 => {
                out.push((f, FV::B(b.get(i..i + 8).context("pins: wt1 trunc")?)));
                i += 8;
            }
            2 => {
                let (l, ni) = rvarint(b, i)?;
                i = ni;
                out.push((f, FV::B(b.get(i..i + l).context("pins: wt2 trunc")?)));
                i += l;
            }
            5 => {
                out.push((f, FV::B(b.get(i..i + 4).context("pins: wt5 trunc")?)));
                i += 4;
            }
            _ => bail!("pins: wire type {wt}"),
        }
    }
    Ok(out)
}

/// Recursive descent: a node is a server entry when it has field 2 =
/// "https://…" bytes and a vendor (field 6); otherwise recurse into
/// every length-delimited child.
fn walk(b: &[u8], out: &mut Vec<FreshEdge>) {
    let fs = match fields(b) {
        Ok(f) => f,
        Err(_) => return,
    };
    let (mut url, mut vendor, mut kind, mut token_key, mut protocol, mut preferred_path) =
        (None, None, None, None, None, None);
    let mut pins: Vec<&[u8]> = Vec::new();
    for (f, v) in &fs {
        match (f, v) {
            (1, FV::V(x)) => kind = kind.or(Some(*x)),
            (2, FV::B(s)) => {
                if url.is_none() && s.starts_with(b"https://") {
                    url = Some(*s);
                }
            }
            (3, FV::B(s)) => pins.push(s),
            (4, FV::B(s)) => token_key = token_key.or(Some(*s)),
            (6, FV::B(s)) => vendor = vendor.or(Some(*s)),
            (8, FV::B(s)) => preferred_path = preferred_path.or(Some(*s)),
            (9, FV::B(s)) => protocol = protocol.or(Some(*s)),
            _ => {}
        }
    }
    if let (Some(u), Some(v)) = (url, vendor) {
        out.push(FreshEdge {
            kind,
            url: String::from_utf8_lossy(u).into_owned(),
            vendor: Some(String::from_utf8_lossy(v).into_owned()),
            pins: pins
                .iter()
                .filter(|p| spki_kind(p).is_some())
                .map(|p| p.to_vec())
                .collect(),
            token_key: token_key.map(|t| t.to_vec()),
            protocol: protocol.map(|p| String::from_utf8_lossy(p).into_owned()),
            preferred_path: preferred_path.map(|p| String::from_utf8_lossy(p).into_owned()),
        });
        return;
    }
    for (_, v) in &fs {
        if let FV::B(s) = v {
            walk(s, out);
        }
    }
}

// ---- helpers ----

/// Key-type name for an SPKI DER blob, matching config::pins_spki's
/// accepted kinds. None = not a recognizable EC P-256 / RSA-2048 SPKI.
fn spki_kind(der: &[u8]) -> Option<&'static str> {
    const EC_OID: &[u8] = &[0x06, 0x07, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01];
    const P256_OID: &[u8] = &[0x06, 0x08, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07];
    const RSA_OID: &[u8] = &[
        0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x01,
    ];
    if der.first() != Some(&0x30) {
        return None;
    }
    if contains(der, RSA_OID) && der.len() == 294 {
        return Some("rsa-2048");
    }
    if contains(der, EC_OID) && contains(der, P256_OID) {
        return Some("ec-secp256r1");
    }
    None
}

fn contains(hay: &[u8], needle: &[u8]) -> bool {
    hay.windows(needle.len()).any(|w| w == needle)
}

fn host_of_url(url: &str) -> String {
    let u = url.strip_prefix("https://").unwrap_or(url);
    let u = u.split('/').next().unwrap_or(u);
    if u.contains(':') {
        u.to_string()
    } else {
        format!("{u}:443")
    }
}

fn b64(der: &[u8]) -> String {
    use base64::engine::general_purpose::STANDARD;
    use base64::Engine;
    STANDARD.encode(der)
}

fn pin_json(der: &[u8]) -> Value {
    json!({"type": spki_kind(der).unwrap_or("ec-secp256r1"), "spki_b64": b64(der)})
}

fn hash8(spki: &[u8]) -> String {
    let h: [u8; 8] = Sha256::digest(spki).as_slice()[..8].try_into().unwrap();
    hex::encode(h)
}

/// Decoded pin SPKIs of an existing servers.json entry.
fn existing_pins(obj: &Map<String, Value>) -> Vec<Vec<u8>> {
    let mut out = Vec::new();
    for key in ["pin_tls", "alternate_tls_pins"] {
        let pins = match obj.get(key) {
            Some(Value::Object(p)) => vec![Value::Object(p.clone())],
            Some(Value::Array(a)) => a.clone(),
            _ => continue,
        };
        for p in pins {
            if let Some(s) = p.get("spki_b64").and_then(Value::as_str) {
                if let Ok(der) = crate::config::decode_b64(s) {
                    out.push(der);
                }
            }
        }
    }
    out
}

fn rvarint(b: &[u8], mut i: usize) -> Result<(usize, usize)> {
    let (mut r, mut s) = (0usize, 0u32);
    loop {
        let c = *b.get(i).context("pins: varint oob")?;
        i += 1;
        r |= ((c & 0x7f) as usize) << s;
        s += 7;
        if c & 0x80 == 0 {
            return Ok((r, i));
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    // real 91-byte EC P-256 SPKI (CloudFlare cp* edge pin shape)
    const SPKI_B64: &str =
        "MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAEp2qj5dF70XrvK/MEETesFIIY2BEDliQs433W1i1MZTV78bpsdaI24IaakIee8QewtvNJqInNlfl+8Dfa7beBHA==";

    fn spki() -> Vec<u8> {
        crate::config::decode_b64(SPKI_B64).unwrap()
    }

    fn varint(mut v: u64) -> Vec<u8> {
        let mut o = Vec::new();
        loop {
            let b = (v & 0x7f) as u8;
            v >>= 7;
            if v == 0 {
                o.push(b);
                return o;
            }
            o.push(b | 0x80);
        }
    }

    fn pb_bytes(field: usize, b: &[u8]) -> Vec<u8> {
        let mut o = varint(((field as u64) << 3) | 2);
        o.extend(varint(b.len() as u64));
        o.extend_from_slice(b);
        o
    }

    fn pb_str(field: usize, s: &str) -> Vec<u8> {
        pb_bytes(field, s.as_bytes())
    }

    fn pb_varint(field: usize, v: u64) -> Vec<u8> {
        let mut o = varint((field as u64) << 3);
        o.extend(varint(v));
        o
    }

    fn entry(url: &str, pins: &[&[u8]]) -> Vec<u8> {
        let mut e = pb_varint(1, 2);
        e.extend(pb_str(2, url));
        for p in pins {
            e.extend(pb_bytes(3, p));
        }
        e.extend(pb_bytes(4, &spki())); // token_key
        e.extend(pb_str(6, "CloudFlare"));
        e.extend(pb_str(8, "https://alt.example/x"));
        e.extend(pb_str(9, "h2"));
        e
    }

    #[test]
    fn walks_server_entries() {
        let pin = spki();
        let mut cfg = pb_bytes(1, &entry("https://cp4.example:443", &[&pin]));
        cfg.extend(pb_bytes(2, b"not-a-server")); // sibling junk: recursed, ignored
        let mut out = Vec::new();
        walk(&cfg, &mut out);
        assert_eq!(out.len(), 1);
        assert_eq!(out[0].url, "https://cp4.example:443");
        assert_eq!(out[0].vendor.as_deref(), Some("CloudFlare"));
        assert_eq!(out[0].pins, vec![pin.clone()]);
        assert_eq!(out[0].kind, Some(2));
        assert_eq!(out[0].protocol.as_deref(), Some("h2"));
    }

    #[test]
    fn apply_rotates_and_appends() {
        let dir = std::env::temp_dir().join(format!("pins_test_{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("servers.json");
        std::fs::write(
            &path,
            r#"[{"kind":2,"url":"https://cp4.example:443","vendor":"CloudFlare","pin_tls":{"type":"ec-secp256r1","spki_b64":"AQ=="}}]"#,
        )
        .unwrap();

        let pin = spki();
        let mut other = pin.clone();
        other[12] ^= 0xff; // distinct second pin
        let mut fresh = vec![
            FreshEdge {
                kind: Some(2),
                url: "https://cp4.example:443".into(),
                vendor: Some("CloudFlare".into()),
                pins: vec![pin.clone(), other.clone()],
                token_key: Some(spki()),
                protocol: Some("h2".into()),
                preferred_path: None,
            },
            FreshEdge {
                kind: Some(2),
                url: "https://cp5.example:443".into(),
                vendor: Some("CloudFlare".into()),
                pins: vec![pin.clone()],
                token_key: None,
                protocol: None,
                preferred_path: None,
            },
        ];
        // pad past the stub guard
        for i in 0..(MIN_EDGES - fresh.len()) {
            fresh.push(FreshEdge {
                kind: None,
                url: format!("https://e{i}.example:443"),
                vendor: Some("Filler".into()),
                pins: vec![pin.clone()],
                token_key: None,
                protocol: None,
                preferred_path: None,
            });
        }
        let report = apply(path.to_str().unwrap(), &fresh).unwrap();
        assert_eq!(report.rotations, 1);
        assert_eq!(report.added, MIN_EDGES - 1);

        let servers = crate::config::load(path.to_str().unwrap()).unwrap();
        assert_eq!(crate::config::pins_spki(&servers[0]).unwrap(), vec![pin.clone(), other]);
        assert_eq!(servers[1].url, "https://cp5.example:443");
        assert_eq!(
            crate::config::pins_spki(&servers[1]).unwrap(),
            vec![pin.clone()]
        );
        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn apply_rejects_stub_and_skips_unchanged() {
        let dir = std::env::temp_dir().join(format!("pins_stub_{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("servers.json");
        std::fs::write(&path, r#"[]"#).unwrap();

        // stub guard
        let stub: Vec<FreshEdge> = (0..MIN_EDGES - 1)
            .map(|i| FreshEdge {
                kind: None,
                url: format!("https://e{i}.example:443"),
                vendor: Some("X".into()),
                pins: vec![spki()],
                token_key: None,
                protocol: None,
                preferred_path: None,
            })
            .collect();
        assert!(apply(path.to_str().unwrap(), &stub).is_err());

        // populate, then re-apply the same set: no change, no write
        let fresh: Vec<FreshEdge> = (0..MIN_EDGES)
            .map(|i| FreshEdge {
                kind: None,
                url: format!("https://e{i}.example:443"),
                vendor: Some("X".into()),
                pins: vec![spki()],
                token_key: None,
                protocol: None,
                preferred_path: None,
            })
            .collect();
        let report = apply(path.to_str().unwrap(), &fresh).unwrap();
        assert_eq!(report.changed(), MIN_EDGES);
        let once = std::fs::read_to_string(&path).unwrap();
        let again = apply(path.to_str().unwrap(), &fresh).unwrap();
        assert_eq!(again.changed(), 0);
        assert_eq!(std::fs::read_to_string(&path).unwrap(), once);
        std::fs::remove_dir_all(&dir).ok();
    }
}
