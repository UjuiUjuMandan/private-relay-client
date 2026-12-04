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

fn core_data_now() -> f64 {
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default();
    now.as_secs_f64() - 978_307_200.0 // Core Data epoch (2001-01-01)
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
    fn push(&mut self, v: Val) -> u64 {
        self.o.push(v);
        (self.o.len() - 1) as u64
    }
    fn finish(self) -> Vec<Val> {
        self.o
    }
}

/// NSMutableArray $class object:
///   { "$classname": "NSMutableArray", "$classes": [NSMutableArray, NSArray, NSObject] }
fn mutable_array_class(b: &mut AB) -> u64 {
    let nsm = b.str("NSMutableArray");
    let nsarray = b.str("NSArray");
    let nsobject = b.str("NSObject");
    let arr = b.array(&[nsm, nsarray, nsobject]);
    let classes = b.str("$classes");
    let classname = b.str("$classname");
    b.dict(&[
        ("$classname", Val::Uid(classname)),
        ("$classes", Val::Uid(arr)),
    ])
}

/// NSDate {NS.time: <real>, $class: NSDate class}
fn date_object(b: &mut AB, t: f64) -> u64 {
    let clsname = b.str("NSDate");
    let cls = b.dict(&[("$classname", Val::Uid(clsname))]);
    let time = b.real(t);
    b.dict(&[("NS.time", Val::Uid(time)), ("$class", Val::Uid(cls))])
}


/// Build the NSPSignatureInfo archive; returns bplist bytes.
/// $top  = {certificates: Uid(1), signature: Uid(6), signatureAlgorithm: 1}
/// $objects = [$null, {NS.objects:[2,3,4],$class:5}, cert0, cert1,
///             cert2, NSMutableArray class, sig]
fn nsp_signature_info(cfg_sig: &[u8], certs: &[Vec<u8>]) -> Result<Vec<u8>> {
    if certs.len() < 3 {
        bail!("need 3 certificates, got {}", certs.len());
    }
    let mut b = AB::new();
    let cls = mutable_array_class(&mut b);
    let c0 = b.data(&certs[0]);
    let c1 = b.data(&certs[1]);
    let c2 = b.data(&certs[2]);
    let sigobj = b.data(cfg_sig);
    let certs_arr = b.array(&[c0, c1, c2]);
    let certdict = b.dict(&[
        ("NS.objects", Val::Array(
            vec![Val::Uid(c0), Val::Uid(c1), Val::Uid(c2)])),
        ("$class", Val::Uid(cls)),
    ]);
    let _ = certs_arr;
    let salg = b.str("signatureAlgorithm");
    let scerts = b.str("certificates");
    let ssig = b.str("signature");
    let salgval = b.push(Val::Int(1));
    let top = b.dict(&[
        ("certificates", Val::Uid(certdict)),
        ("signature", Val::Uid(sigobj)),
        ("signatureAlgorithm", Val::Uid(salgval)),
    ]);
    let _ = salg;
    let _ = scerts;
    let _ = ssig;
    let objrefs: Vec<Val> = (1..b.o.len() as u64).map(Val::Uid).collect();
    let objs = b.push(Val::Array(objrefs));
    let version = b.push(Val::Int(100000));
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
    let nsp_cfg = nsp_configuration(cfg, &etag_b64(cfg));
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
    Ok(format!("installed etag {}...", &etag_b64(cfg)[..12]))
}

/// Build the NSPConfiguration archive; returns bplist bytes.
pub fn nsp_configuration(cfg: &[u8], etag: &str) -> Vec<u8> {
    let mut b = AB::new();
    let cls = mutable_array_class(&mut b);

    // $top — every value is a Uid into $objects (indices follow).
    // Objects (indices 1..) mirror build_payload's nsp_objs:
    //   1: 1
    //   2: true
    //   3: "mask-api.icloud.com"        (ServerHost)
    //   4: cfg                          (ProxyConfigurationData)
    //   5: 2                            (enabled)
    //   6: 268303596                    (ProxyTrafficState)
    //   7: etag                         (Etag)
    //   8: 0
    //   9: NSDate                        (timestamp)
    //   10: 0
    //   11: false
    //   12: NSMutableArray class
    let one = b.push(Val::Int(1));
    let tru = b.push(Val::Bool(true));
    let host = b.str("mask-api.icloud.com");
    let cfgblob = b.data(cfg);
    let enabled = b.push(Val::Int(2));
    let traffic = b.push(Val::Int(268303596));
    let etagobj = b.str(etag);
    let zero = b.push(Val::Int(0));
    let ts = date_object(&mut b, core_data_now());
    let zero2 = b.push(Val::Int(0));
    let fals = b.push(Val::Bool(false));

    // $top values (Uid refs into the object list above)
    let u = |i: u64| Val::Uid(i);
    let top = b.dict(&[
        ("AnyAppEnabledDate", u(0)),
        ("Epoch", u(8)),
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
        ("ProxyAccountType", u(enabled)),
        ("ProxyAccountUnlimited", u(fals)),
        ("ProxyConfiguration", u(0)),
        ("ProxyConfigurationData", u(cfgblob)),
        ("ProxyTrafficState", u(traffic)),
        ("ResetTomorrowDate", u(0)),
        ("SubscriberEnabledFromNonSettingsApp", u(zero2)),
        ("TrialConfigVersion", u(0)),
        ("UserPreferredTier", u(enabled)),
        ("UserTier", u(enabled)),
        ("WillResetSubscriberTierTomorrow", u(fals)),
        ("diskVersion", Val::Int(DISK_VERSION)),
        ("enabled", u(enabled)),
        ("persist-metrics", u(0)),
        ("resurrectionDate", u(0)),
        ("timestamp", u(0)),
        ("version", u(one)),
    ]);
    let _ = (tru, cls);

    // $objects array = all objects 1..N (skip the leading $null)
    let objrefs: Vec<Val> = (1..b.o.len() as u64).map(u).collect();
    let objs = b.push(Val::Array(objrefs));
    let version = b.push(Val::Int(100000));
    let archiver = b.str("NSKeyedArchiver");
    let stop = b.str("$top");
    let sversion = b.str("$version");
    let sarchiver = b.str("$archiver");
    let sobjects = b.str("$objects");
    let arch = b.dict(&[
        ("$version", u(version)),
        ("$archiver", u(archiver)),
        ("$top", u(top)),
        ("$objects", u(objs)),
    ]);
    let _ = (stop, sversion, sarchiver, sobjects);

    bplist::write(&b.finish(), arch as usize)
}
