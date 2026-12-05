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

use std::process::Command;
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
    /// also pushed to NSP via POLICY_GEOHASH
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

const NSP_JOB: &str = "gui/501/com.apple.networkserviceproxy";

fn start_nsp() {
    // the CANONICAL system job — the account stack (Settings toggle)
    // drives iPR through this label; any other job label leaves the
    // toggle untoggable. Injection rides the GUI-domain
    // DYLD_INSERT_LIBRARIES (apply_mode); tools/policyblock/
    // policyblock.dylib is a symlink to the live dylib so stale cached
    // env values can never abort unrelated apps at dyld.
    let _ = std::process::Command::new("launchctl")
        .args(["kickstart", NSP_JOB])
        .status();
}

/// Apply the mode directly: the daemon runs as a gui/501 launchd job,
/// so its `launchctl setenv` lands in the GUI domain's launchd — the
/// same domain that owns NSP. (The SSH "wrong domain" trap only ever
/// applied to SSH-spawned processes.) This replaces the
/// local.pb.envset LaunchAgent, which is deleted.
fn apply_mode(mode: &str, uid: u32, geohash: &str) {
    // global GUI-domain injection: the canonical system NSP job spawns
    // from this env. tools/policyblock/policyblock.dylib is a SYMLINK to
    // the live dylib — stale cached values (login-session env) always
    // resolve, so a rename can never abort unrelated apps at dyld.
    let lc = |args: &[&str]| {
        let _ = std::process::Command::new("launchctl").args(args).status();
    };
    lc(&[
        "setenv",
        "DYLD_INSERT_LIBRARIES",
        "/Users/v/git/private-relay-client/tools/policy/policy.dylib",
    ]);
    // fetch-fail gate per mode (see policy.m): proxy/pin/off fail NSP's
    // own refetches so the installed config stays; direct lets NSP fetch.
    match mode {
        "proxy" | "pin" | "off" => lc(&["setenv", "POLICY_FETCHFAIL", "1"]),
        _ => lc(&["unsetenv", "POLICY_FETCHFAIL"]),
    }
    match mode {
        // allow: passive dylib (no tier force, no stubs). pin: divert
        // immortalization. none: also passive — the region-native state
        // must be visible with the toggle ON, so the dylib must NOT
        // force the tier (unset POLICY = off-branch tier→FREE force =
        // Disabled, which hides Not Supported and locks the toggle).
        "proxy" | "pin" | "direct" => lc(&["setenv", "POLICY", mode]),
        _ => lc(&["unsetenv", "POLICY"]),
    }
    // geohash override for NSP (Core Location yields the CN cell; the
    // edge-side vendor/path selection may be region-gated). Single
    // source of truth = config.toml `geohash`; empty = follow location.
    if geohash.is_empty() {
        lc(&["unsetenv", "POLICY_GEOHASH"]);
    } else {
        lc(&["setenv", "POLICY_GEOHASH", geohash]);
    }
    let _ = uid; // kept for symmetry with the old agent call
}


/// `none` mode: the region-native state. Fetch the config DIRECT (no
/// proxy — the CN source decides the region), install whatever comes
/// back (even a 0-tier-2 stub), and never force the toggle either way
/// (POLICY unset — the dylib stays passive). installed_healthy() is
/// false for a stub by design, so the allow/pin self-heal is skipped.
/// Route the mode to its ensure step.
fn ensure_for(args: &Args, mode: &str) {
    match mode {
        "proxy" | "pin" => ensure_payload(args, mode),
        "direct" => ensure_direct(args),
        "off" => ensure_off(),
        _ => {
            // off-like: just cycle NSP so the env applies
            ensure_off();
        }
    }
}

fn nsp_disable() {
    // park the system job so nothing respawns while the daemon is
    // mid-install; re-enabled right before the fresh spawn.
    let _ = std::process::Command::new("launchctl")
        .args(["disable", NSP_JOB])
        .status();
}

fn nsp_enable() {
    let _ = std::process::Command::new("launchctl")
        .args(["enable", NSP_JOB])
        .status();
}


/// `off` mode: divert must never happen (tier force 1 at spawn) and
/// the toggle must flip off (Disabled report unstubbed). NO install —
/// whatever payload sits in the domain stays inert while NSP is
/// Disabled. Just cycle NSP so it picks up the env.
fn ensure_off() {
    nsp_disable();
    pkill_nsp();
    std::thread::sleep(Duration::from_secs(5));
    nsp_enable();
    start_nsp();
    std::thread::sleep(Duration::from_secs(5));
}

fn ensure_direct(args: &Args) {
    // Hold NSP down for the WHOLE fetch+install. It must not stay
    // alive (no self-correction) and must not respawn (the respawn
    // reads the old payload). Disable the job → kill → install →
    // verify the domain → enable → start fresh: the spawn reads the
    // direct config.
    nsp_disable();
    pkill_nsp();
    std::thread::sleep(Duration::from_secs(5));
    let mut installed = None;
    for round in 1..=3 {
        match goodconfig::run_once_direct() {
            Ok(t) => {
                let dom = goodconfig::installed_etag();
                if dom.as_deref() == Some(t.as_str()) {
                    log::info!("goodconfig (direct round {round}): domain holds {t}…");
                    installed = Some(t);
                    break;
                }
                log::warn!(
                    "goodconfig (direct round {round}): etag mismatch: fetched {t}… domain {:?}",
                    dom.as_deref().map(|d| &d[..12.min(d.len())])
                );
            }
            Err(e) => {
                log::warn!("goodconfig (direct round {round}) failed: {e:?}");
            }
        }
        std::thread::sleep(Duration::from_secs(3));
    }
    nsp_enable();
    start_nsp(); // the fresh spawn reads the direct config
    std::thread::sleep(Duration::from_secs(5));
    let _ = installed;
}

/// Make the domain hold a healthy payload for proxy|pin mode.
/// NSP flushes its in-memory prefs on exit — anything written before
/// a dying NSP's flush gets clobbered. Order matters:
///   0. disable the launchd job — a respawn between the env change
///      (apply_mode) and the kill would grab the STALE env and linger
///   1. SIGTERM NSP  → its exit-flush lands (whatever it held)
///   2. install      → LAST write to the domain; nothing dies after
///   3. enable + start NSP → spawn reads the fresh import + new env
fn ensure_payload(args: &Args, mode: &str) {
    nsp_disable();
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
            Err(e) => log::warn!("goodconfig (round {round}) failed: {e:?}"),
        }
        if goodconfig::installed_healthy() {
            log::info!("goodconfig: payload healthy (round {round})");
            // the ONLY spawn of the round happens AFTER the install:
            // NSP reads the healthy domain, and nothing dies after
            // the install to flush over it.
            nsp_enable();
            start_nsp();
            std::thread::sleep(Duration::from_secs(5));
            return;
        }
        std::thread::sleep(Duration::from_secs(10));
    }
    log::warn!("goodconfig: payload still unhealthy after 3 rounds");
    nsp_enable();
    start_nsp(); // never leave NSP down
}

pub fn run(args: Args) -> Result<()> {
    // config watcher state: mtime-gated — stat() only (no data read,
    // no parse) unless the file actually changed. 1 s poll of a stat
    // is metadata-only; a full read+serde parse 3600×/hour is not.
    let mut last_mtime = std::fs::metadata(&args.conf_file)
        .and_then(|m| m.modified())
        .ok();
    let mut last = read_mode(&args.conf_file);
    let mut next = Some(std::time::Instant::now() + args.interval);
    let mut nsp_check = Some(std::time::Instant::now());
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
    ensure_for(&args, &last);

    loop {
        // 1. policy mode watcher (1 s poll, mtime-gated: the file is
        // parsed only when its modification time changed)
        let mtime = std::fs::metadata(&args.conf_file)
            .and_then(|m| m.modified())
            .ok();
        if mtime != last_mtime {
            last_mtime = mtime;
            let m = read_mode(&args.conf_file);
            if !m.is_empty() && m != last {
                log::info!("daemon: policy mode {last:?} → {m:?}: restart NSP");
                last = m.clone();
                apply_mode(&last, args.uid, &args.geohash);
                ensure_for(&args, &m);
                if last == "direct" {
                    next = Some(std::time::Instant::now() + args.interval);
                }
            }
        }

        // 2. self-healing: in proxy|pin the payload must stay healthy
        // (NSP overwrites it with the region-locked stub when it
        // chews through a disable cycle). Cheap check every loop.
        // none mode: the stub IS the healthy state — nothing to heal;
        // re-assert the direct config only on the interval schedule.
        if (last == "proxy" || last == "pin")
            && !goodconfig::installed_healthy()
        {
            log::info!("daemon: payload unhealthy in {last} mode — ensure");
            ensure_payload(&args, &last);
            next = Some(std::time::Instant::now() + args.interval);
        }

        // 3. goodconfig schedule (fresh config fetch)
        if next_due(&mut next, args.interval) {
            if last == "direct" {
                match goodconfig::run_once_direct() {
                    Ok(s) => log::info!("goodconfig: {s}"),
                    Err(e) => log::warn!("goodconfig failed: {e:?}"),
                }
            } else {
                match goodconfig::run_once(&args.socks_listen, &args.gc_proxy, &last, false) {
                    Ok(s) => log::info!("goodconfig: {s}"),
                    Err(e) => log::warn!("goodconfig failed: {e:?}"),
                }
            }
        }

        // 4. NSP liveness: the daemon owns the lifecycle (local.nsp,
        // KeepAlive=false — no launchd auto-respawn). Respawn if it
        // died (crash, manual kill, job-disable cascade). Also assert
        // the system job stays disabled and kill any un-injected spawn.
        if next_due(&mut nsp_check, Duration::from_secs(10)) {
            if !nsp_alive() {
                log::warn!("daemon: NSP not running — respawning");
                start_nsp();
            }
        }
        std::thread::sleep(Duration::from_secs(1));
    }
}

/// pgrep-based liveness (the daemon must not depend on launchd state).
fn nsp_alive() -> bool {
    Command::new("pgrep")
        .args(["-x", "networkserviceproxy"])
        .output()
        .map(|o| o.status.success())
        .unwrap_or(false)
}

/// Current policy mode from config.toml ([policy].mode).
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
