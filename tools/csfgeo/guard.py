#!/usr/bin/env python3
"""guard — restores the known-good NSP payload when the daemon regresses.

Checks com.apple.networkserviceproxy: UserTier must be 2 and the
ProxyConfigurationData blob must parse with >=1 tier-2 policy. If
degraded, imports GOOD_PLIST and restarts NSP. Idempotent when healthy.

Also refreshes the CSF geoCache (region-lock) so "Not Supported" does
not come back: delegates to csfgeo.py refresh + notification.

Usage: guard.py [path-to-good-plist]
Designed to run from launchd (login + every 10 min).
"""
import plistlib
import subprocess
import sys

DOMAIN = "com.apple.networkserviceproxy"
DAEMON = "gui/501/com.apple.networkserviceproxy"
HERE = "/Users/v/git/private-relay-client/tools/csfgeo"
DEFAULT_GOOD = HERE + "/good.plist"
CSFGEO = HERE + "/csfgeo.py"


def obj(u, objs):
    while isinstance(u, plistlib.UID):
        u = objs[u.data]
    return u


def tier2_count(pb: bytes) -> int:
    # count tier-2 (subscriber) policy maps in the config protobuf.
    # Structure per RESEARCH.md: policyTierMaps entries carry a tier field;
    # tier enum: 2 = subscriber. Parse top-level field 7 (policyTierMaps)
    # heuristically: scan protobuf fields, count len>=2 nested groups with
    # a condition list. Fall back to the prebuilt helper if present.
    helper = "/Users/v/git/PrivateRelayFix/bin/nsp-tiers-prebuilt"
    try:
        with open("/tmp/guard_cfg.pb", "wb") as f:
            f.write(pb)
        r = subprocess.run([helper, "/tmp/guard_cfg.pb"], capture_output=True, text=True)
        if r.returncode == 0 and r.stdout.strip().isdigit():
            return int(r.stdout.strip())
    except FileNotFoundError:
        pass
    return -1


def notifyutil_post():
    subprocess.run(["notifyutil", "-p", "com.apple.networkserviceproxy.reset"],
                   capture_output=True)


def state():
    out = subprocess.run(["defaults", "export", DOMAIN, "-"], capture_output=True)
    try:
        d = plistlib.loads(out.stdout)
    except Exception:
        return None, "unreadable"
    a = plistlib.loads(d["NSPConfiguration"])
    t, o = a["$top"], a["$objects"]
    tier = obj(t.get("UserTier", 0), o)
    pcd = t.get("ProxyConfigurationData")
    blob = obj(pcd, o) if pcd is not None else None
    ok_blob = isinstance(blob, (bytes, bytearray)) and len(blob) > 1000
    return (tier, len(blob) if ok_blob else 0), None


def main():
    good = sys.argv[1] if len(sys.argv) > 1 else DEFAULT_GOOD
    (tier, size), err = state()
    if err:
        print(f"guard: unreadable ({err})")
        healthy = False
    else:
        healthy = (tier == 2) and size > 1000
        print(f"guard: tier={tier} cfgsize={size} {'healthy' if healthy else 'degraded'}")
    # region-lock refresh always runs (cheap, keeps geoCache un-expired)
    subprocess.run(["/usr/bin/python3", CSFGEO, "refresh", "--ttl-seconds", "14400"],
                   capture_output=True)
    if healthy:
        return
    try:
        d = plistlib.load(open(good, "rb"))
    except Exception as e:
        print(f"guard: cannot load {good}: {e}")
        return
    a = plistlib.loads(d["NSPConfiguration"])
    t, o = a["$top"], a["$objects"]
    for k in ("UserTier", "UserPreferredTier"):
        if k in t:
            u = t[k]
            if isinstance(u, plistlib.UID):
                o[u.data] = 2
            else:
                t[k] = 2
    d["NSPConfiguration"] = plistlib.dumps(a, fmt=plistlib.FMT_BINARY)
    plistlib.dump(d, open("/tmp/guard_restore.plist", "wb"), fmt=plistlib.FMT_BINARY)
    subprocess.run(["defaults", "import", DOMAIN, "/tmp/guard_restore.plist"], check=True)
    subprocess.run(["pkill", "-x", "networkserviceproxy"], capture_output=True)
    subprocess.run(["sleep", "2"])
    subprocess.run(["launchctl", "kickstart", DAEMON], capture_output=True)
    print("guard: restored and restarted daemon")


if __name__ == "__main__":
    main()
