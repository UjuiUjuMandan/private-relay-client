//! config.toml — the daemon's single config file. Replaces CLI-flag
//! piles and the legacy tools/policy/mode mirror (removed).

use anyhow::{Context, Result};
use serde::Deserialize;

#[derive(Deserialize, Debug, Clone, Default)]
pub struct Policy {
    /// off | allow | pin — see tools/policy/block.m
    #[serde(default = "default_mode")]
    pub mode: String,
    /// policy dylib path (DYLD_INSERT_LIBRARIES value)
    #[serde(default = "default_dylib")]
    pub dylib: String,
}

#[derive(Deserialize, Debug, Clone)]
pub struct Daemon {
    #[serde(default = "default_listen")]
    pub listen: String,
    #[serde(default = "default_config")]
    pub config: String,
    #[serde(default = "default_bundle")]
    pub bundle: String,
    #[serde(default = "default_vendor")]
    pub vendor: String,
    #[serde(default)]
    pub geohash: String,
    /// goodconfig install period, seconds
    #[serde(default = "default_interval")]
    pub interval: u64,
    /// token bundle refresh, seconds (0 = off)
    #[serde(default = "default_refresh")]
    pub refresh: u64,
    /// GUI session uid that owns NSP
    #[serde(default = "default_uid")]
    pub uid: u32,
    /// transport for the SOCKS relay dials: false = h2/TCP (default),
    /// true = h3/QUIC (see the README route matrix — h3 works for the
    /// Cloudflare single-hop and the Apple→Fastly/CF chains)
    #[serde(default)]
    pub h3: bool,
    #[serde(default)]
    pub policy: Policy,
    /// fetch route for the goodconfig config download. Empty/absent =
    /// through relayd's own SOCKS listener (the relay itself);
    /// otherwise a proxy URL/host:port passed to curl --socks5-hostname
    /// (e.g. "socks5h://127.0.0.1:1681") — useful on first boot when
    /// the relay itself is not up yet.
    #[serde(default)]
    pub goodconfig: Goodconfig,
}

#[derive(Deserialize, Debug, Clone, Default)]
pub struct Goodconfig {
    /// empty = relayd's own listener
    #[serde(default)]
    pub proxy: String,
}

fn default_mode() -> String { "off".into() }
fn default_dylib() -> String { "tools/policy/policy.dylib".into() }
fn default_listen() -> String { "127.0.0.1:18083".into() }
fn default_config() -> String { "servers.json".into() }
fn default_bundle() -> String { "tokens/bundle.json".into() }
fn default_vendor() -> String { "CloudFlare".into() }
fn default_interval() -> u64 { 1800 }
fn default_refresh() -> u64 { 6 * 3600 }
fn default_uid() -> u32 { 501 }

impl Daemon {
    pub fn load(path: &str) -> Result<Self> {
        let raw = std::fs::read_to_string(path)
            .with_context(|| format!("config: read {path}"))?;
        toml::from_str(&raw).with_context(|| format!("config: parse {path}"))
    }
}
