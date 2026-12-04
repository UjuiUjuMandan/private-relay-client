//! daemon mode: relayd as THE single launchd job for the whole system.
//! = socks proxy + two loops that replace local.pb.envset and
//! local.goodconfig:
//!
//!   1. policy loop — watches tools/policyblock/mode (the "config");
//!      on change writes the env var in the GUI domain (via the
//!      local.pb.envset agent shell — the GUI launchd owns NSP, an SSH
//!      `launchctl setenv` lands in the wrong domain) and restarts NSP.
//!   2. goodconfig loop — every INTERVAL, installs the known-good
//!      config through relayd's own SOCKS listener (only in
//!      allow|pin mode).
//!
//! envset mechanism: we run the tiny envset-gui.sh through
//! `launchctl asuser 501` → `launchctl kickstart gui/501/local.pb.envset`,
//! which runs envset-gui.sh INSIDE the GUI domain.

use std::time::Duration;

use anyhow::Result;

use crate::goodconfig;

pub struct Args {
    /// policyblock mode file (watched)
    pub mode_file: String,
    /// relayd's own SOCKS5 listener, for the goodconfig fetch route
    pub socks_listen: String,
    /// goodconfig install period
    pub interval: Duration,
    /// uid of the GUI session that owns NSP (501)
    pub uid: u32,
}

fn restart_nsp() {
    let _ = std::process::Command::new("pkill")
        .args(["-x", "networkserviceproxy"])
        .status();
    std::thread::sleep(Duration::from_secs(2));
    let _ = std::process::Command::new("launchctl")
        .args([
            "kickstart",
            &format!("gui/{}/com.apple.networkserviceproxy", 501),
        ])
        .status();
}

/// Kick the envset agent inside the GUI domain so it applies the mode.
fn apply_mode_via_agent(uid: u32) {
    let _ = std::process::Command::new("launchctl")
        .args(["kickstart", &format!("gui/{uid}/local.pb.envset")])
        .status();
}

pub fn run(args: Args) -> Result<()> {
    let mut last = read_mode(&args.mode_file);
    let mut next = None;
    log::info!("daemon: policy mode = {last:?}; goodconfig every {:?}", args.interval);
    // apply the mode we started with
    apply_mode_via_agent(args.uid);

    loop {
        // 1. policy mode watcher (1 s poll — the file is tiny)
        let m = read_mode(&args.mode_file);
        if m != last {
            log::info!("daemon: policy mode {last:?} → {m:?}: restart NSP");
            last = m.clone();
            apply_mode_via_agent(args.uid);
            std::thread::sleep(Duration::from_secs(1));
            restart_nsp();
        }

        // 2. goodconfig schedule
        if next_due(&mut next, args.interval) {
            match goodconfig::run_once(&args.socks_listen) {
                Ok(s) => log::info!("goodconfig: {s}"),
                Err(e) => log::warn!("goodconfig failed: {e}"),
            }
        }
        std::thread::sleep(Duration::from_secs(1));
    }
}

fn read_mode(path: &str) -> String {
    std::fs::read_to_string(path)
        .map(|s| s.trim().to_string())
        .unwrap_or_else(|_| "off".into())
}

fn next_due(next: &mut Option<std::time::Instant>, interval: Duration) -> bool {
    let now = std::time::Instant::now();
    let due = match *next {
        None => false, // first tick fires on schedule, not at boot
        Some(t) => now >= t,
    };
    if due {
        *next = Some(now + interval);
    }
    due
}
