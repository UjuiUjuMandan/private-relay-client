//! Build + install the known-good iPR payload. Constructs the two
//! NSKeyedArchiver archives from scratch (the config blob rides as
//! opaque DATA — no round-trip of the live graph), merges the live
//! per-device keys, writes the top-level bplist and imports it with
//! `defaults`.

use anyhow::{bail, Context, Result};
use std::process::Command;

use base64::Engine;

use crate::bplist::{self, Val};
use crate::goodconfig::DISK_VERSION;

/// SHA-256 of the config, standard base64 — the Etag value.
pub fn etag_b64(cfg: &[u8]) -> String {
    use sha2::{Digest, Sha256};
    let h = Sha256::digest(cfg);
    base64::engine::general_purpose::STANDARD.encode(h)
}

fn unix_now() -> f64 {
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default();
    now.as_secs_f64()
}

/// Explicit object-table builder. index 0 = "$null" (plistlib
/// convention). Containers take (key, Val) pairs: `Val::Uid(i)` is a
/// reference to object i; any other Val is inlined as a new object.
struct AB {
    o: Vec<Val>,
}

impl AB {
    fn new() -> Self {
        AB { o: vec![Val::Str("$null".into())] }
    }
    fn ref_of(&mut self, v: Val) -> u64 {
        match v {
            Val::Uid(i) => i,
            other => {
                self.o.push(other);
                (self.o.len() - 1) as u64
            }
        }
    }
    fn dict(&mut self, kv: &[(&str, Val)]) -> u64 {
        let mut keyrefs = Vec::with_capacity(kv.len());
        let mut valrefs = Vec::with_capacity(kv.len());
        for (k, v) in kv {
            keyrefs.push(self.str(k));
            valrefs.push(self.ref_of(v.clone()));
        }
        self.push(Val::VDict { keyrefs, valrefs })
    }
    fn str(&mut self, s: &str) -> u64 {
        self.push(Val::Str(s.into()))
    }
    fn real(&mut self, v: f64) -> u64 {
        self.push(Val::Real(v))
    }
    fn int(&mut self, v: i64) -> u64 {
        self.push(Val::Int(v))
    }
    fn data(&mut self, d: &[u8]) -> u64 {
        self.push(Val::Data(d.to_vec()))
    }
    fn array(&mut self, refs: &[u64]) -> u64 {
        self.push(Val::Array(refs.iter().map(|r| Val::Uid(*r)).collect()))
    }
    /// keyed-archive dict: every Val::Uid value is written as a
    /// UID-marker OBJECT (0x80) that NSKeyedUnarchiver resolves
    /// through $objects — Apple's form. A direct ref (plain `dict`)
    /// makes NSP read "(etag was (null))" / "value for key
    /// (signature) is not an object". Scalars stay direct.
    fn dict_keyed(&mut self, kv: &[(&str, Val)]) -> u64 {
        let mut keyrefs = Vec::with_capacity(kv.len());
        let mut valrefs = Vec::with_capacity(kv.len());
        for (k, v) in kv {
            keyrefs.push(self.str(k));
            let vi = match v {
                Val::Uid(i) => self.push(Val::Uid(*i)),
                other => {
                    self.o.push(other.clone());
                    (self.o.len() - 1) as u64
                }
            };
            valrefs.push(vi);
        }
        self.push(Val::VDict { keyrefs, valrefs })
    }
    /// keyed-archive array (NSMutableArray NS.objects): elements are
    /// refs to UID-marker objects, matching Apple's archives.
    fn array_keyed(&mut self, refs: &[u64]) -> u64 {
        let mut elems = Vec::with_capacity(refs.len());
        for r in refs {
            elems.push(self.push(Val::Uid(*r)));
        }
        self.push(Val::Array(elems.iter().map(|i| Val::Uid(*i)).collect()))
    }
    fn push(&mut self, v: Val) -> u64 {
        self.o.push(v);
        (self.o.len() - 1) as u64
    }
    fn finish(self) -> Vec<Val> {
        self.o
    }
}

/// Build the NSPSignatureInfo archive — an exact port of
/// tools/goodconfig/goodconfig.py build_payload() (plistlib output,
/// verified live: NSP logged SecKeyVerifySignature and installed the
/// policies).
fn nsp_signature_info(cfg_sig: &[u8], certs: &[Vec<u8>]) -> Result<Vec<u8>> {
    if certs.len() < 3 {
        bail!("need 3 certificates, got {}", certs.len());
    }
    let mut b = AB::new(); // $objects[0] = '$null' (required placeholder)
    let c0 = b.data(&certs[0]);
    let c1 = b.data(&certs[1]);
    let c2 = b.data(&certs[2]);
    let sigobj = b.data(cfg_sig);
    // {$classname: "NSMutableArray", $classes: [NSMutableArray, NSArray, NSObject]}
    let nsm = b.str("NSMutableArray");
    let nsarray = b.str("NSArray");
    let nsobject = b.str("NSObject");
    let classes = b.array(&[nsm, nsarray, nsobject]);
    let cls_arr = b.dict(&[
        ("$classname", Val::Uid(nsm)),
        ("$classes", Val::Uid(classes)),
    ]);
    // {$class: <UID marker>, NS.objects: [UID markers to the 3 certs]}
    let certs_arr = b.array_keyed(&[c0, c1, c2]);
    let cls_marker = b.push(Val::Uid(cls_arr));
    let certdict = b.dict(&[
        ("NS.objects", Val::Uid(certs_arr)),
        ("$class", Val::Uid(cls_marker)),
    ]);
    let top = b.dict_keyed(&[
        ("certificates", Val::Uid(certdict)),
        ("signature", Val::Uid(sigobj)),
        ("signatureAlgorithm", Val::Int(1)),
    ]);
    let objrefs: Vec<Val> = (0..b.o.len() as u64).map(Val::Uid).collect();
    let objs = b.push(Val::Array(objrefs));
    let version = b.int(100000);
    let archiver = b.str("NSKeyedArchiver");
    let arch = b.dict(&[
        ("$version", Val::Uid(version)),
        ("$archiver", Val::Uid(archiver)),
        ("$top", Val::Uid(top)),
        ("$objects", Val::Uid(objs)),
    ]);
    Ok(bplist::write(&b.finish(), arch as usize))
}


/// One install run: build the payload for `cfg` (+sig+certs), merge
/// the live per-device keys, write the top-level bplist, import it.
pub fn build_and_install(
    cfg: &[u8],
    sig: &[u8],
    certs: &[Vec<u8>],
) -> Result<String> {
    // the python script's proven form: sha256-b64 of the config
    let etag = etag_b64(cfg);
    let nsp_cfg = nsp_configuration(cfg, &etag);
    let nsp_sig = nsp_signature_info(sig, certs)?;

    // live keys to preserve
    let live = Command::new("defaults")
        .args(["export", crate::goodconfig::DOMAIN, "-"])
        .output()
        .context("defaults export")?;
    if !live.status.success() {
        bail!("defaults export failed");
    }
    std::fs::write("/tmp/gc_live.plist", &live.stdout)?;
    let _ = Command::new("plutil")
        .args(["-convert", "binary1", "/tmp/gc_live.plist"])
        .status();
    let livev = bplist::parse(&std::fs::read("/tmp/gc_live.plist")?)?;
    let lived = livev.as_dict().context("live export not a dict")?;

    let mut b = AB::new();
    let mut kv: Vec<(String, Val)> = Vec::new();
    for k in ["DeviceIdentityInfo", "NSPLastGeohash",
              "NSPProxyAgentManagerPreferences", "NSPServiceStatusManagerInfo"] {
        if let Some(v) = lived.get(k) {
            if let Some(bytes) = v.as_data() {
                let vi = b.data(bytes);
                kv.push((k.to_string(), Val::Uid(vi)));
            }
        }
    }
    let cfgblob = b.data(&nsp_cfg);
    kv.push(("NSPConfiguration".into(), Val::Uid(cfgblob)));
    let sigblob = b.data(&nsp_sig);
    kv.push(("NSPSignatureInfo".into(), Val::Uid(sigblob)));
    kv.sort_by(|a, bb| a.0.cmp(&bb.0));
    let kvr: Vec<(&str, Val)> = kv.iter().map(|(k, v)| (k.as_str(), v.clone())).collect();
    let root = b.dict(&kvr);
    let out = bplist::write(&b.finish(), root as usize);
    std::fs::write("/tmp/goodconfig_rust.plist", &out)?;

    let imp = Command::new("defaults")
        .args([
            "import",
            crate::goodconfig::DOMAIN,
            "/tmp/goodconfig_rust.plist",
        ])
        .status()
        .context("defaults import")?;
    if !imp.success() {
        bail!("defaults import failed");
    }
    Ok(format!("installed etag {}...", &etag[..12.min(etag.len())]))
}

/// Build the NSPConfiguration archive — an exact port of
/// tools/goodconfig/goodconfig.py build_payload() (plistlib output,
/// verified live: NSP logged SecKeyVerifySignature and installed the
/// policies).
pub fn nsp_configuration(cfg: &[u8], etag: &str) -> Vec<u8> {
    let mut b = AB::new(); // $objects[0] = '$null' (required placeholder)
    // $objects mirrors the python script's nsp_objs:
    //   1: 1, 2: true, 3: host, 4: cfg, 5: 2, 6: 268303596,
    //   7: etag, 8: 0 (Epoch), 9: NSDate, 10: 0, 11: false
    let one = b.int(1);
    let tru = b.push(Val::Bool(true));
    let host = b.str("mask-api.icloud.com");
    let cfgblob = b.data(cfg);
    let tier = b.int(2);
    let traffic = b.int(268303596);
    let etagobj = b.str(etag);
    let zero = b.int(0);
    // NSDate with INLINE $classname/$classes and
    // NS.time = unix-now − 2629746 — the python form NSP accepted
    let ndate = b.str("NSDate");
    let nsobject = b.str("NSObject");
    let dclasses = b.array(&[ndate, nsobject]);
    let ts = b.dict(&[
        ("NS.time", Val::Real(unix_now() - 2629746.0)),
        ("$classname", Val::Uid(ndate)),
        ("$classes", Val::Uid(dclasses)),
    ]);
    let zero2 = b.int(0);
    let fals = b.push(Val::Bool(false));

    // $top values (Uid refs into the object list above)
    let u = |i: u64| Val::Uid(i);
    let top = b.dict_keyed(&[
        ("AnyAppEnabledDate", u(0)),
        ("Epoch", u(zero)),
        ("Etag", u(etagobj)),
        ("GeohashOverride", u(0)),
        ("GeohashSharingEnabled", u(one)),
        ("InProcessFlowDivert", u(0)),
        ("PreferredPathRoutingEnabled", u(one)),
        ("PrivacyProxyConfigurationFetchDate", u(ts)),
        ("PrivacyProxyConfigurationOverrideServerPath", u(0)),
        ("PrivacyProxyConfigurationServerEnabled", u(one)),
        ("PrivacyProxyConfigurationServerHost", u(host)),
        ("PrivacyProxyConfigurationServerPort", u(0)),
        ("PrivateAccessTokensAllowTools", u(0)),
        ("PrivateAccessTokensEnabled", u(one)),
        ("ProxyAccountType", u(tier)),
        ("ProxyAccountUnlimited", u(fals)),
        ("ProxyConfiguration", u(0)),
        ("ProxyConfigurationData", u(cfgblob)),
        ("ProxyTrafficState", u(traffic)),
        ("ResetTomorrowDate", u(0)),
        ("SubscriberEnabledFromNonSettingsApp", u(zero2)),
        ("TrialConfigVersion", u(0)),
        ("UserPreferredTier", u(tier)),
        ("UserTier", u(tier)),
        ("WillResetSubscriberTierTomorrow", u(fals)),
        ("diskVersion", Val::Int(DISK_VERSION)),
        ("enabled", u(tru)),
        ("persist-metrics", u(0)),
        ("resurrectionDate", u(0)),
        ("timestamp", u(0)),
        ("version", u(one)),
    ]);

    // $objects array = ALL objects 0..N INCLUDING the leading '$null' —
    // NSKeyedUnarchiver requires the null placeholder at $objects[0].
    let objrefs: Vec<Val> = (0..b.o.len() as u64).map(u).collect();
    let objs = b.push(Val::Array(objrefs));
    let version = b.int(100000);
    let archiver = b.str("NSKeyedArchiver");
    let arch = b.dict(&[
        ("$version", u(version)),
        ("$archiver", u(archiver)),
        ("$top", u(top)),
        ("$objects", u(objs)),
    ]);

    bplist::write(&b.finish(), arch as usize)
}
