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
    /// sec-ch-geohash cell — the single source of truth (config.toml);
    /// also pushed to NSP via POLICYBLOCK_GEOHASH
    pub geohash: String,
}

fn pkill_nsp() {
    // SIGTERM only (clean NSP exit — its in-memory prefs flush lands
    // NOW, before any install; `kickstart -k` does a hard kill that
    // leaves the NE session wedged). NSP stays down until start_nsp.
    let _ = std::process::Command::new("pkill")
        .args(["-x", "networkserviceproxy"])
        .status();
    std::thread::sleep(Duration::from_secs(3));
}

fn start_nsp() {
    let _ = std::process::Command::new("launchctl")
        .args([
            "kickstart",
            &format!("gui/{}/com.apple.networkserviceproxy", 501),
        ])
        .status();
}

/// Apply the mode directly: the daemon runs as a gui/501 launchd job,
/// so its `launchctl setenv` lands in the GUI domain's launchd — the
/// same domain that owns NSP. (The SSH "wrong domain" trap only ever
/// applied to SSH-spawned processes.) This replaces the
/// local.pb.envset LaunchAgent, which is deleted.
fn apply_mode(mode: &str, uid: u32, geohash: &str) {
    let dyld = "/Users/v/git/private-relay-client/tools/policyblock/policyblock.dylib";
    let lc = |args: &[&str]| {
        let _ = std::process::Command::new("launchctl").args(args).status();
    };
    lc(&["setenv", "DYLD_INSERT_LIBRARIES", dyld]);
    match mode {
        "allow" | "pin" => lc(&["setenv", "POLICY", mode]),
        _ => lc(&["unsetenv", "POLICY"]),
    }
    // geohash override for NSP (Core Location yields the CN cell; the
    // edge-side vendor/path selection may be region-gated). Single
    // source of truth = config.toml `geohash`; empty = follow location.
    if geohash.is_empty() {
        lc(&["unsetenv", "POLICYBLOCK_GEOHASH"]);
    } else {
        lc(&["setenv", "POLICYBLOCK_GEOHASH", geohash]);
    }
    let _ = uid; // kept for symmetry with the old agent call
}


/// Make the domain hold a healthy payload for allow|pin mode.
/// NSP flushes its in-memory prefs on exit — anything written before
/// a dying NSP's flush gets clobbered. Order matters:
///   1. SIGTERM NSP  → its exit-flush lands (whatever it held)
///   2. install      → LAST write to the domain; nothing dies after
///   3. start NSP    → spawn reads the fresh import
fn ensure_payload(args: &Args, mode: &str) {
    for round in 1..=3 {
        // SIGTERM the running NSP FIRST: its exit-flush (whatever it
        // held) lands now. Keep NSP DOWN while fetching+installing —
        // an NSP spawned on the old domain sits in Unsupported Region
        // and refetches/writes the region-locked stub; killing it
        // AFTER the install lets that flush revert the fresh install
        // (observed live: install → ~10s → unhealthy → install flap).
        pkill_nsp();
        std::thread::sleep(Duration::from_secs(8));
        match goodconfig::run_once(&args.socks_listen, &args.gc_proxy, mode, true) {
            Ok(s) => log::info!("goodconfig (round {round}): {s}"),
            Err(e) => log::warn!("goodconfig (round {round}) failed: {e}"),
        }
        if goodconfig::installed_healthy() {
            log::info!("goodconfig: payload healthy (round {round})");
            // the ONLY spawn of the round happens AFTER the install:
            // NSP reads the healthy domain, and nothing dies after
            // the install to flush over it.
            start_nsp();
            std::thread::sleep(Duration::from_secs(5));
            return;
        }
        std::thread::sleep(Duration::from_secs(10));
    }
    log::warn!("goodconfig: payload still unhealthy after 3 rounds");
    start_nsp(); // never leave NSP down
}

pub fn run(args: Args) -> Result<()> {
    let mut last = read_mode(&args.conf_file);
    let mut next = Some(std::time::Instant::now() + args.interval);
    log::info!("daemon: policy mode = {last:?}; goodconfig every {:?}", args.interval);
    // apply the mode we started with. NSP reads env only at spawn,
    // and it may be running under a STALE env from before this
    // daemon started (or from a manual env.sh run) — always restart
    // it once at startup so the config takes effect.
    apply_mode(&last, args.uid, &args.geohash);
    // NSP flushes its in-memory prefs on exit; a dying process can
    // clobber a fresh import. Flush first (NSP stays down — the
    // ensure_payload install starts it again after landing the
    // payload, so the spawn also picks up the env change).
    pkill_nsp();
    std::thread::sleep(Duration::from_secs(5));
    ensure_payload(&args, &last);

    loop {
        // 1. policy mode watcher (1 s poll — the file is tiny)
        let m = read_mode(&args.conf_file);
        if m != last {
            log::info!("daemon: policy mode {last:?} → {m:?}: restart NSP");
            last = m.clone();
            apply_mode(&last, args.uid, &args.geohash);
            ensure_payload(&args, &m);
        }

        // 2. self-healing: in allow|pin the payload must stay healthy
        // (NSP overwrites it with the region-locked stub when it
        // chews through a disable cycle). Cheap check every loop.
        if (last == "allow" || last == "pin")
            && !goodconfig::installed_healthy()
        {
            log::info!("daemon: payload unhealthy in {last} mode — ensure");
            ensure_payload(&args, &last);
            next = Some(std::time::Instant::now() + args.interval);
        }

        // 3. goodconfig schedule (fresh config fetch)
        if next_due(&mut next, args.interval) {
            match goodconfig::run_once(&args.socks_listen, &args.gc_proxy, &last, false) {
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
