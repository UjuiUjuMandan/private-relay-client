//! goodconfig loop for daemon mode — fetch + verify + install the
//! known-good (non-region-locked) iPR config into
//! com.apple.networkserviceproxy, routed through relayd's OWN SOCKS5
//! listener (no external proxy dependency).

use anyhow::{bail, Context, Result};
use std::process::Command;

pub const DOMAIN: &str = "com.apple.networkserviceproxy";
pub const DISK_VERSION: i64 = 24; // macOS 26.6 build expects 24 (27 = macOS 27 builds)
const URL: &str = "https://mask-api.icloud.com/v6_2/fetchConfigFile";
const TIERS_HELPER: &str = "/Users/v/git/PrivateRelayFix/bin/nsp-tiers-prebuilt";

/// One install run: fetch via relayd's SOCKS listener, verify,
/// install. `mode` comes from config.toml ([policy].mode); `force`
/// installs even in off mode (an installed, decodable payload keeps
/// NSP's spawn loop stable while disabled). Returns a log line.
pub fn run_once(socks_listen: &str, proxy: &str, mode: &str, force: bool) -> Result<String> {
    if mode != "proxy" && mode != "pin" && !force {
        return Ok(format!("mode={mode}: payload not needed (off mode)"));
    }
    if installed_healthy() {
        return Ok("payload healthy, nothing to do".into());
    }
    let via = if proxy.is_empty() { socks_listen } else { proxy };
    let route = if proxy.is_empty() { "own listener" } else { "external proxy" };
    let body = match fetch(via) {
        Ok(b) => {
            log::info!("goodconfig: fetched via {route}");
            b
        }
        Err(e) if !proxy.is_empty() => {
            log::warn!("goodconfig: external proxy failed ({e}); retrying via own listener");
            let b = fetch(socks_listen)?;
            log::info!("goodconfig: fetched via own listener (fallback)");
            b
        }
        Err(e) => return Err(e),
    };
    let ok = split(&body)?;
    let n = tier_count(&ok.cfg)?;
    if n < 1 {
        bail!("fetched config has {n} tier-2 policies — egress region unsupported; keeping existing payload");
    }
    log::info!("goodconfig: {n} tier-2 policies");
    crate::payload::build_and_install(&ok.cfg, &ok.sig, &ok.certs)
}

/// `direct` mode: fetch DIRECT (no socks route — the CN source decides the
/// region) and install whatever comes back, even a 0-tier-2 stub. This
/// holds the native region state; nothing pins the toggle either way.
pub fn run_once_direct() -> Result<String> {
    if installed_healthy() {
        // a supported payload is installed — overwrite with the direct
        // config to restore the region-native state
        log::info!("goodconfig: supported payload present; replacing with direct config");
    }
    let model = Command::new("sysctl").arg("-n").arg("hw.model").output()?;
    let ver = Command::new("sw_vers").arg("-productVersion").output()?;
    let build = Command::new("sw_vers").arg("-buildVersion").output()?;
    let client_info = format!(
        "{} macOS;{};{}",
        String::from_utf8_lossy(&model.stdout).trim(),
        String::from_utf8_lossy(&ver.stdout).trim(),
        String::from_utf8_lossy(&build.stdout).trim(),
    );
    let out = Command::new("curl")
        .args([
            "-sS", "-f", "-m", "40", "-o", "/tmp/gc_body.bin", URL,
            "-H", &format!("X-Mask-Client-Info: {client_info}"),
            "-H", "X-Mask-User-Tier: SUBSCRIBER_UNLIMITED",
        ])
        .output()
        .context("direct fetch")?;
    if !out.status.success() {
        bail!("direct fetch failed: {}", String::from_utf8_lossy(&out.stderr).trim());
    }
    let body = std::fs::read("/tmp/gc_body.bin")?;
    let ok = split(&body)?;
    let n = tier_count(&ok.cfg)?;
    log::info!("goodconfig: direct config has {n} tier-2 policies");
    crate::payload::build_and_install(&ok.cfg, &ok.sig, &ok.certs)?;
    Ok(crate::payload::etag_b64(&ok.cfg))
}

/// The etag currently in NSP's domain (nested NSPConfiguration archive).
pub fn installed_etag() -> Option<String> {
    let out = Command::new("defaults")
        .args(["export", DOMAIN, "-"])
        .output()
        .ok()?;
    if !out.status.success() {
        log::info!("goodconfig: domain export failed (status {})", out.status);
        return None;
    }
    // the export is XML — convert to binary like build_and_install does
    if std::fs::write("/tmp/gc_dom.plist", &out.stdout).is_err() {
        return None;
    }
    let _ = Command::new("plutil")
        .args(["-convert", "binary1", "/tmp/gc_dom.plist"])
        .status();
    let bin = match std::fs::read("/tmp/gc_dom.plist") {
        Ok(b) => b,
        Err(e) => {
            log::info!("goodconfig: domain plist read failed: {e}");
            return None;
        }
    };
    let v = match crate::bplist::parse(&bin) {
        Ok(v) => v,
        Err(e) => {
            log::info!("goodconfig: domain parse failed: {e}");
            return None;
        }
    };
    let d = match v.as_dict() {
        Some(d) => d,
        None => {
            log::info!("goodconfig: domain root not a dict");
            return None;
        }
    };
    let cfg = match d.get("NSPConfiguration").and_then(|v| v.as_data()) {
        Some(c) => c,
        None => {
            log::info!("goodconfig: domain NSPConfiguration missing/not data");
            return None;
        }
    };
    let inner = match crate::bplist::parse(cfg) {
        Ok(v) => v,
        Err(e) => {
            log::info!("goodconfig: inner parse failed: {e}");
            return None;
        }
    };
    let (_, objs) = match crate::bplist::archive(&inner) {
        Ok(x) => x,
        Err(e) => {
            log::info!("goodconfig: inner archive failed: {e}");
            return None;
        }
    };
    for o in objs {
        if let Some(s) = o.as_str() {
            if s.len() == 44 && !s.contains(' ') {
                return Some(s.to_string());
            }
        }
    }
    log::info!("goodconfig: no 44-char etag string in {} objects", objs.len());
    None
}

/// True when NSP's domain currently holds the config with this etag.
pub fn installed_etag_matches(expect: &str) -> bool {
    installed_etag().as_deref() == Some(expect)
}

/// GET the signed config wrapper through our own SOCKS5 listener.
fn fetch(socks_listen: &str) -> Result<Vec<u8>> {
    fetch_to(socks_listen, "/tmp/gc_body.bin")
}

/// GET the signed config wrapper via a SOCKS5 route, into `out_path`.
/// Shared with the pins refresh (which uses its own tmp file so the
/// daemon-thread goodconfig fetch and the pins fetch never race on
/// the output path).
pub(crate) fn fetch_to(socks_listen: &str, out_path: &str) -> Result<Vec<u8>> {
    let model = Command::new("sysctl").arg("-n").arg("hw.model").output()?;
    let ver = Command::new("sw_vers").arg("-productVersion").output()?;
    let build = Command::new("sw_vers").arg("-buildVersion").output()?;
    let client_info = format!(
        "{} macOS;{};{}",
        String::from_utf8_lossy(&model.stdout).trim(),
        String::from_utf8_lossy(&ver.stdout).trim(),
        String::from_utf8_lossy(&build.stdout).trim(),
    );
    let out = Command::new("curl")
        .args([
            "-sS", "-f", "-m", "40", "-o", out_path, URL,
            "--socks5-hostname", socks_listen,
            "-H", &format!("X-Mask-Client-Info: {client_info}"),
            "-H", "X-Mask-User-Tier: SUBSCRIBER_UNLIMITED",
        ])
        .output()
        .context("curl fetch")?;
    if !out.status.success() {
        bail!("fetch failed: {}", String::from_utf8_lossy(&out.stderr).trim());
    }
    Ok(std::fs::read(out_path)?)
}

pub struct SplitOk {
    pub cfg: Vec<u8>,
    pub sig: Vec<u8>,
    pub certs: Vec<Vec<u8>>,
}

/// Split the signed-config wrapper protobuf into (cfg, sig, certs)
/// and verify the ECDSA P-256 signature with the response's own leaf.
pub fn split(body: &[u8]) -> Result<SplitOk> {
    let (mut cfg, mut sig, mut certs): (Option<Vec<u8>>, Option<Vec<u8>>, Vec<Vec<u8>>) = (None, None, Vec::new());
    let mut i = 0;
    while i < body.len() {
        let (k, ni) = varint(body, i)?;
        i = ni;
        let (f, wt) = (k >> 3, k & 7);
        match wt {
            2 => {
                let (n, ni) = varint(body, i)?;
                i = ni;
                let v = body.get(i..i + n).context("wrapper trunc")?;
                i += n;
                match f {
                    1 => cfg = Some(v.to_vec()),
                    2 => sig = Some(v.to_vec()),
                    3 => certs.push(v.to_vec()),
                    _ => {}
                }
            }
            0 => {
                let (_, ni) = varint(body, i)?;
                i = ni;
            }
            _ => bail!("not a signed config wrapper (wire type {wt})"),
        }
    }
    let cfg = cfg.context("field 1 (config) missing")?;
    let sig = sig.context("field 2 (signature) missing")?;
    if certs.len() < 3 {
        bail!("need 3 certificates, got {}", certs.len());
    }
    if !verify_sig(&cfg, &sig, &certs[0])? {
        bail!("config signature invalid");
    }
    Ok(SplitOk { cfg, sig, certs })
}

fn varint(b: &[u8], mut i: usize) -> Result<(usize, usize)> {
    let (mut r, mut s) = (0usize, 0usize);
    loop {
        let c = *b.get(i).context("varint oob")?;
        i += 1;
        r |= ((c & 0x7f) as usize) << s;
        s += 7;
        if c & 0x80 == 0 {
            return Ok((r, i));
        }
    }
}

/// ECDSA P-256 verify via openssl (same trust path as the Python
/// tool: signature over the config with the leaf's embedded pubkey).
/// Uses per-call temp paths: the pins-refresh thread and the
/// goodconfig thread both `split()` responses concurrently.
fn verify_sig(cfg: &[u8], sig: &[u8], leaf: &[u8]) -> Result<bool> {
    use std::sync::atomic::{AtomicU64, Ordering};
    static SEQ: AtomicU64 = AtomicU64::new(0);
    let tag = format!(
        "/tmp/gc_{}_{}",
        std::process::id(),
        SEQ.fetch_add(1, Ordering::Relaxed)
    );
    let (leaf_p, pub_p, sig_p, cfg_p) = (
        format!("{tag}_leaf.der"),
        format!("{tag}_pub.pem"),
        format!("{tag}_sig.bin"),
        format!("{tag}_cfg.bin"),
    );
    let cleanup = || {
        for p in [&leaf_p, &pub_p, &sig_p, &cfg_p] {
            let _ = std::fs::remove_file(p);
        }
    };
    std::fs::write(&leaf_p, leaf)?;
    let pubkey = Command::new("openssl")
        .args(["x509", "-inform", "DER", "-in", &leaf_p, "-pubkey", "-noout"])
        .output()?;
    if !pubkey.status.success() {
        cleanup();
        bail!("openssl x509: {}", String::from_utf8_lossy(&pubkey.stderr));
    }
    std::fs::write(&pub_p, pubkey.stdout)?;
    std::fs::write(&sig_p, sig)?;
    std::fs::write(&cfg_p, cfg)?;
    let r = Command::new("openssl")
        .args([
            "dgst", "-sha256", "-verify", &pub_p, "-signature", &sig_p, &cfg_p,
        ])
        .output();
    cleanup();
    Ok(r.map(|o| String::from_utf8_lossy(&o.stdout).contains("Verified OK")).unwrap_or(false))
}

/// Count tier-2 policies via the prebuilt helper.
fn tier_count(cfg: &[u8]) -> Result<usize> {
    std::fs::write("/tmp/gc_cfg.pb", cfg)?;
    let r = Command::new(TIERS_HELPER).arg("/tmp/gc_cfg.pb").output()?;
    Ok(String::from_utf8_lossy(&r.stdout).trim().parse().unwrap_or(0))
}

/// Healthy = NSPConfiguration installed with a real config blob,
/// UserTier == 2, >=1 tier-2 policy in the blob. Used by the daemon
/// to verify an install actually stuck (NSP flushes its own prefs on
/// exit and can clobber a fresh import — and its own CN-egress
/// refetch installs a tier-2 full-size blob with 0 tier-2 policies,
/// the region-locked stub).
pub fn installed_healthy() -> bool {
    let out = match Command::new("defaults").args(["export", DOMAIN, "-"]).output() {
        Ok(o) if o.status.success() => o.stdout,
        _ => return false,
    };
    std::fs::write("/tmp/gc_live.plist", &out).ok();
    let _ = Command::new("plutil").args(["-convert", "binary1", "/tmp/gc_live.plist"]).status();
    let raw = match std::fs::read("/tmp/gc_live.plist") {
        Ok(r) => r,
        Err(_) => return false,
    };
    let v = match crate::bplist::parse(&raw) {
        Ok(v) => v,
        Err(_) => return false,
    };
    let d = match v.as_dict() {
        Some(d) => d,
        None => return false,
    };
    let Some(cfgblob) = d.get("NSPConfiguration").and_then(|x| x.as_data()) else {
        return false;
    };
    let Ok(arch) = crate::bplist::parse(cfgblob) else { return false };
    let Ok((top, objs)) = crate::bplist::archive(&arch) else { return false };
    // NSP-decodeability guards — mirror NSP's exact on-disk failures.
    // A direct (non-UID) $top value is the old broken form; and after
    // NSP REJECTS a config it nulls the etag in memory, so its
    // exit-flush persists an archive whose Etag resolves to '$null'
    // ("etag was (null)"). The marker must resolve to a real string.
    if !matches!(top.get("Etag"), Some(crate::bplist::Val::Uid(_))) {
        return false;
    }
    let etag_ok = top
        .get("Etag")
        .and_then(|t| t.deref(objs).as_str())
        .map(|e| !e.is_empty() && e != "$null")
        .unwrap_or(false);
    if !etag_ok {
        return false;
    }
    let tier = top.get("UserTier").map(|t| t.deref(objs).as_int()).flatten();
    let Some(cfg) = top
        .get("ProxyConfigurationData")
        .and_then(|t| t.deref(objs).as_data())
    else {
        return false;
    };
    if tier != Some(2) || cfg.len() <= 1000 {
        return false;
    }
    // The signature info must decode the way NSP reads it:
    // signature → bytes, certificates → an NSMutableArray of ≥3
    // certs. A broken $class dict ($classname pointing at the
    // '$classname' KEY string instead of the class name) produced
    // "No valid certificates to verify signed configuration" while
    // every other value still resolved fine.
    let Some(sigblob) = d.get("NSPSignatureInfo").and_then(|x| x.as_data()) else {
        return false;
    };
    let Ok(sarch) = crate::bplist::parse(sigblob) else { return false };
    let Ok((stop, sobjs)) = crate::bplist::archive(&sarch) else { return false };
    let sig_ok = stop
        .get("signature")
        .and_then(|t| t.deref(sobjs).as_data())
        .map(|s| !s.is_empty())
        .unwrap_or(false);
    let Some(certsdict) = stop
        .get("certificates")
        .and_then(|t| t.deref(sobjs).as_dict())
    else {
        return false;
    };
    let class_ok = certsdict
        .get("$class")
        .and_then(|t| t.deref(sobjs).as_dict())
        .and_then(|c| c.get("$classname"))
        .and_then(|n| n.as_str())
        == Some("NSMutableArray");
    let mut certs = 0usize;
    if let Some(crate::bplist::Val::Array(items)) =
        certsdict.get("NS.objects").map(|t| t.deref(sobjs))
    {
        for it in items {
            if it.deref(sobjs).as_data().map(|b| b.len() > 100).unwrap_or(false) {
                certs += 1;
            }
        }
    }
    if !sig_ok || !class_ok || certs < 3 {
        return false;
    }
    // The tier-2 policy count is the real discriminator: NSP's own
    // CN-egress refetch installs a tier==2, full-size blob with ZERO
    // tier-2 policies (region-locked stub). The cheap checks alone
    // call it healthy while NSP sits in Unsupported Region.
    std::fs::write("/tmp/gc_health.pb", cfg).is_ok()
        && Command::new(TIERS_HELPER)
            .arg("/tmp/gc_health.pb")
            .output()
            .map(|o| {
                String::from_utf8_lossy(&o.stdout)
                    .trim()
                    .parse::<usize>()
                    .unwrap_or(0)
                    >= 1
            })
            .unwrap_or(false)
}
