//! goodconfig loop for daemon mode — drives the install of the
//! known-good (non-region-locked) iPR config into
//! com.apple.networkserviceproxy, periodically, routed through
//! relayd's OWN SOCKS5 listener (no external proxy dependency).
//!
//! The payload assembly (NSKeyedArchiver binary plists with the exact
//! archive shape macOS 26.6 expects) shells out to the proven Python
//! tool tools/goodconfig/goodconfig.py — single source of truth for the
//! byte format; this module owns the schedule + routing.

use anyhow::{Context, Result};
use std::process::Command;

pub const INSTALLER: &str = "tools/goodconfig/goodconfig.py";
/// Payload only matters in allow|pin mode (ENV1 auto-off tears the
/// divert down anyway).
pub const MODE_FILE: &str = "tools/policyblock/mode";

/// Current policyblock mode, "" if unreadable.
pub fn current_mode() -> String {
    std::fs::read_to_string(MODE_FILE)
        .map(|s| s.trim().to_string())
        .unwrap_or_default()
}

/// One install run via the Python installer, proxied through relayd's
/// own SOCKS5 listener. Returns the installer's stdout tail for logs.
pub fn run_once(socks_listen: &str) -> Result<String> {
    let mode = current_mode();
    if mode != "allow" && mode != "pin" {
        return Ok(format!("mode={mode}: payload not needed (off mode)"));
    }
    let out = Command::new("python3")
        .args([
            INSTALLER,
            "install",
            "--via",
            "socks",
            "--proxy",
            socks_listen,
            "--force",
        ])
        .output()
        .with_context(|| format!("run {INSTALLER}"))?;
    let mut tail = String::from_utf8_lossy(&out.stdout).to_string();
    if !out.status.success() {
        tail.push_str(&String::from_utf8_lossy(&out.stderr));
        anyhow::bail!("installer exit {}: {tail}", out.status);
    }
    Ok(tail.lines().last().unwrap_or("").to_string())
}
