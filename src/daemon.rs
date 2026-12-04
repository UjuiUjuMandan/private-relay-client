//! daemon mode: relayd as THE single launchd job for the whole system.
//! = socks proxy + two loops (replaces local.pb.envset +
//! local.goodconfig, both deleted):
//!
//!   1. policy loop — watches config.toml ([policy].mode is the live
//!      config); on change applies POLICY=<mode> +
//!      DYLD_INSERT_LIBRARIES with `launchctl setenv` (lands in the
//!      GUI domain — this daemon IS a gui/501 job, so its launchctl
//!      hits the launchd that owns NSP) and restarts NSP.
//!   2. goodconfig loop — every INTERVAL, installs the known-good
//!      config through relayd's own SOCKS listener (only in
//!      allow|pin mode).

use std::time::Duration;

use anyhow::Result;

use crate::goodconfig;

pub struct Args {
    /// config.toml path (watched — [policy].mode is the live config)
    pub conf_file: String,
    /// relayd's own SOCKS5 listener, for the goodconfig fetch route
    pub socks_listen: String,
    /// optional external proxy for the goodconfig fetch ("" = own listener)
    pub gc_proxy: String,
    /// goodconfig install period
    pub interval: Duration,
    /// uid of the GUI session that owns NSP (501)
    pub uid: u32,
}

fn restart_nsp() {
    // kill+restart in ONE launchd-controlled step. pkill + kickstart
    // races launchd's own respawn and leaves the NE session wedged
    // (NSP comes up unable to decode its config → no divert);
    // `kickstart -k` lets launchd do the full tear-down/re-init.
    let _ = std::process::Command::new("launchctl")
        .args([
            "kickstart",
            "-k",
            &format!("gui/{}/com.apple.networkserviceproxy", 501),
        ])
        .status();
}

/// Apply the mode directly: the daemon runs as a gui/501 launchd job,
/// so its `launchctl setenv` lands in the GUI domain's launchd — the
/// same domain that owns NSP. (The SSH "wrong domain" trap only ever
/// applied to SSH-spawned processes.) This replaces the
/// local.pb.envset LaunchAgent, which is deleted.
fn apply_mode(mode: &str, uid: u32) {
    let dyld = "/Users/v/git/private-relay-client/tools/policyblock/policyblock.dylib";
    let lc = |args: &[&str]| {
        let _ = std::process::Command::new("launchctl").args(args).status();
    };
    lc(&["setenv", "DYLD_INSERT_LIBRARIES", dyld]);
    match mode {
        "allow" | "pin" => lc(&["setenv", "POLICY", mode]),
        _ => lc(&["unsetenv", "POLICY"]),
    }
    let _ = uid; // kept for symmetry with the old agent call
}


/// Make the domain hold a healthy payload for allow|pin mode.
/// NSP flushes its in-memory prefs on exit — a dying process clobbers
/// a fresh import (async, lands after `defaults import`). So:
/// install → restart NSP (its flush re-clobbers) → WAIT for it to
/// settle → install AGAIN (nothing dies after this) → verify.
fn ensure_payload(args: &Args, mode: &str) {
    for round in 1..=3 {
        // pre-install: makes the dying NSP's flush harmless
        let _ = goodconfig::run_once(&args.socks_listen, &args.gc_proxy, mode);
        std::thread::sleep(Duration::from_secs(5));
        restart_nsp();
        std::thread::sleep(Duration::from_secs(10)); // let it die + flush + respawn
        // post-install: lands AFTER all exit-flushes
        match goodconfig::run_once(&args.socks_listen, &args.gc_proxy, mode) {
            Ok(s) => log::info!("goodconfig (round {round}): {s}"),
            Err(e) => log::warn!("goodconfig (round {round}) failed: {e}"),
        }
        std::thread::sleep(Duration::from_secs(5));
        if goodconfig::installed_healthy() {
            log::info!("goodconfig: payload healthy (round {round})");
            return;
        }
    }
    log::warn!("goodconfig: payload still unhealthy after 3 rounds");
}

pub fn run(args: Args) -> Result<()> {
    let mut last = read_mode(&args.conf_file);
    let mut next = Some(std::time::Instant::now() + args.interval);
    log::info!("daemon: policy mode = {last:?}; goodconfig every {:?}", args.interval);
    // apply the mode we started with. NSP reads env only at spawn,
    // and it may be running under a STALE env from before this
    // daemon started (or from a manual env.sh run) — always restart
    // it once at startup so the config takes effect.
    apply_mode(&last, args.uid);
    // NSP flushes its in-memory prefs on exit; a dying process can
    // clobber a fresh import. Flush first, then ensure the payload.
    restart_nsp();
    std::thread::sleep(Duration::from_secs(5));
    if last == "allow" || last == "pin" {
        ensure_payload(&args, &last);
    }

    loop {
        // 1. policy mode watcher (1 s poll — the file is tiny)
        let m = read_mode(&args.conf_file);
        if m != last {
            log::info!("daemon: policy mode {last:?} → {m:?}: restart NSP");
            last = m.clone();
            apply_mode(&last, args.uid);
            // flush the previous NSP's in-memory prefs (it may hold the
            // region-locked stub) before ensuring the payload
            restart_nsp();
            std::thread::sleep(Duration::from_secs(5));
            if m == "allow" || m == "pin" {
                ensure_payload(&args, &m);
            }
        }

        // 2. goodconfig schedule
        if next_due(&mut next, args.interval) {
            match goodconfig::run_once(&args.socks_listen, &args.gc_proxy, &last) {
                Ok(s) => log::info!("goodconfig: {s}"),
                Err(e) => log::warn!("goodconfig failed: {e}"),
            }
        }
        std::thread::sleep(Duration::from_secs(1));
    }
}

/// Current policyblock mode from config.toml ([policy].mode).
fn read_mode(path: &str) -> String {
    crate::conf::Daemon::load(path)
        .map(|c| c.policy.mode.trim().to_string())
        .unwrap_or_else(|e| {
            log::warn!("config: {e:#}; keeping current mode");
            String::new()
        })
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
