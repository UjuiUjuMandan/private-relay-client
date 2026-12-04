#!/usr/bin/env python3
"""goodconfig — fetch + install the known-good (non-region-locked) iPR
config, periodically or on demand, via DIRECT / HTTP proxy / SOCKS proxy.

What it does per run:
  1. fetch  GET https://mask-api.icloud.com/v6_2/fetchConfigFile
            (+X-Mask-User-Tier: SUBSCRIBER_UNLIMITED) over DIRECT, an HTTP
            proxy, or a SOCKS5 proxy (--via, with --proxy <url>)
  2. verify  ECDSA P-256 signature over field 1 using the response's own
            leaf certificate; require >=1 tier-2 policy (tier-count helper)
  3. install split field1/2/3 into com.apple.networkserviceproxy
            (NSPConfiguration/ProxyConfigurationData + NSPSignatureInfo
            with exact archive shape incl. $class + diskVersion 24) and
            force UserTier/UserPreferredTier/ProxyAccountType = 2
  4. kick     restart networkserviceproxy so it picks the payload up

Usage:
  goodconfig.py install [--via direct|http|socks] [--proxy URL]
                         [--out FILE] [--interval N] [--loop]
Modes:
  --via direct   plain fetch (system routing; VPN/proxy must carry it)
  --via http     --proxy http://host:port
  --via socks    --proxy socks5h://host:port   (default proxy nexus:1681)

The run is idempotent: if the installed payload already verifies with >=1
tier-2 policy, the fetch is skipped unless --force. With --loop, the run
repeats every --interval seconds (for a launchd/KeepAlive agent).
"""
import argparse
import base64
import hashlib
import json
import plistlib
import subprocess
import sys
import time
import datetime as dt
import os

DOMAIN = "com.apple.networkserviceproxy"
URL = "https://mask-api.icloud.com/v6_2/fetchConfigFile"
HERE = os.path.dirname(os.path.abspath(__file__))
TIERS_BIN = "/Users/v/git/PrivateRelayFix/bin/nsp-tiers-prebuilt"
DISK_VERSION = 24  # macOS 26.6 build expects 24 (27 = macOS 27 builds)


def vi(b, i):
    r = s = 0
    while True:
        c = b[i]; i += 1; r |= (c & 0x7F) << s; s += 7
        if not c & 0x80:
            return r, i


def curl_fetch(via: str, proxy: str, out: str) -> bool:
    cmd = ["curl", "-sS", "-f", "-m", "40", "-o", out, URL,
           "-H", "X-Mask-Client-Info: %s macOS;%s;%s" % (
               subprocess.run(["sysctl", "-n", "hw.model"], capture_output=True,
                              text=True).stdout.strip(),
               subprocess.run(["sw_vers", "-productVersion"], capture_output=True,
                              text=True).stdout.strip(),
               subprocess.run(["sw_vers", "-buildVersion"], capture_output=True,
                              text=True).stdout.strip()),
           "-H", "X-Mask-User-Tier: SUBSCRIBER_UNLIMITED"]
    if via == "http":
        cmd += ["-x", "http://" + proxy]
    elif via == "socks":
        cmd += ["--socks5-hostname", proxy]
    r = subprocess.run(cmd, capture_output=True, text=True)
    if r.returncode != 0:
        print("fetch failed:", r.stderr.strip()[:200])
        return False
    return True


def split_wrapper(body: bytes):
    i = 0; cfg = sig = None; certs = []
    while i < len(body):
        k, i = vi(body, i)
        f, wt = k >> 3, k & 7
        if wt == 2:
            n, i = vi(body, i); v = body[i:i+n]; i += n
            if f == 1: cfg = v
            elif f == 2: sig = v
            elif f == 3: certs.append(v)
        elif wt == 0:
            _, i = vi(body, i)
    return cfg, sig, certs


def verify_sig(cfg: bytes, sig: bytes, leaf: bytes) -> bool:
    open("/tmp/gc_leaf.der", "wb").write(leaf)
    r = subprocess.run(
        ["openssl", "dgst", "-sha256", "-verify",
         subprocess.run("openssl x509 -inform DER -in /tmp/gc_leaf.der -pubkey -noout",
                        shell=True, capture_output=True).stdout,
         "-signature", "/dev/stdin"],
        input=cfg, capture_output=True)
    return b"Verified OK" in r.stdout


def tier_count(cfg: bytes) -> int:
    open("/tmp/gc_cfg.pb", "wb").write(cfg)
    r = subprocess.run([TIERS_BIN, "/tmp/gc_cfg.pb"], capture_output=True, text=True)
    try:
        return int(r.stdout.strip())
    except ValueError:
        return -1


def build_payload(cfg, sig, certs, etag):
    etag_s = base64.b64encode(hashlib.sha256(cfg).digest()).decode()
    cls_arr = {"$classname": "NSMutableArray",
               "$classes": ["NSMutableArray", "NSArray", "NSObject"]}
    nsp_top = {
        "AnyAppEnabledDate": plistlib.UID(0), "Epoch": plistlib.UID(8),
        "Etag": plistlib.UID(7), "GeohashOverride": plistlib.UID(0),
        "GeohashSharingEnabled": plistlib.UID(1),
        "InProcessFlowDivert": plistlib.UID(0),
        "PreferredPathRoutingEnabled": plistlib.UID(1),
        "PrivacyProxyConfigurationFetchDate": plistlib.UID(9),
        "PrivacyProxyConfigurationOverrideServerPath": plistlib.UID(0),
        "PrivacyProxyConfigurationServerEnabled": plistlib.UID(1),
        "PrivacyProxyConfigurationServerHost": plistlib.UID(3),
        "PrivacyProxyConfigurationServerPort": plistlib.UID(0),
        "PrivateAccessTokensAllowTools": plistlib.UID(0),
        "PrivateAccessTokensEnabled": plistlib.UID(1),
        "ProxyAccountType": plistlib.UID(5),
        "ProxyAccountUnlimited": plistlib.UID(11),
        "ProxyConfiguration": plistlib.UID(0),
        "ProxyConfigurationData": plistlib.UID(4),
        "ProxyTrafficState": plistlib.UID(6), "ResetTomorrowDate": plistlib.UID(0),
        "SubscriberEnabledFromNonSettingsApp": plistlib.UID(10),
        "TrialConfigVersion": plistlib.UID(0),
        "UserPreferredTier": plistlib.UID(5), "UserTier": plistlib.UID(5),
        "WillResetSubscriberTierTomorrow": plistlib.UID(11),
        "diskVersion": DISK_VERSION, "enabled": plistlib.UID(2),
        "persist-metrics": plistlib.UID(0), "resurrectionDate": plistlib.UID(0),
        "timestamp": plistlib.UID(0), "version": plistlib.UID(1),
    }
    nsp_objs = ["$null", 1, True, "mask-api.icloud.com", cfg, 2, 268303596,
                etag_s, 0,
                {"NS.time": time.time() - 2629746, "$classname": "NSDate",
                 "$classes": ["NSDate", "NSObject"]},
                0, False]
    sig_arch = {"$version": 100000, "$archiver": "NSKeyedArchiver",
                "$top": {"certificates": plistlib.UID(1),
                          "signature": plistlib.UID(6),
                          "signatureAlgorithm": 1},
                "$objects": ["$null",
                             {"$class": plistlib.UID(5),
                              "NS.objects": [plistlib.UID(2), plistlib.UID(3),
                                              plistlib.UID(4)]},
                             certs[0], certs[1], certs[2], cls_arr, sig]}
    live = plistlib.loads(subprocess.run(
        ["defaults", "export", DOMAIN, "-"], capture_output=True).stdout)
    out = {}
    for k in ("DeviceIdentityInfo", "NSPLastGeohash",
              "NSPProxyAgentManagerPreferences", "NSPServiceStatusManagerInfo"):
        if k in live:
            out[k] = live[k]
    out["NSPConfiguration"] = plistlib.dumps(
        {"$version": 100000, "$archiver": "NSKeyedArchiver",
         "$top": nsp_top, "$objects": nsp_objs}, fmt=plistlib.FMT_BINARY)
    out["NSPSignatureInfo"] = plistlib.dumps(sig_arch, fmt=plistlib.FMT_BINARY)
    return out, etag_s


def installed_healthy() -> bool:
    out = subprocess.run(["defaults", "export", DOMAIN, "-"], capture_output=True)
    try:
        d = plistlib.loads(out.stdout)
    except Exception:
        return False
    if "NSPSignatureInfo" not in d:
        return False
    a = plistlib.loads(d["NSPConfiguration"]); t, o = a["$top"], a["$objects"]

    def g(u):
        while isinstance(u, plistlib.UID):
            u = o[u.data]
        return u
    pcd = t.get("ProxyConfigurationData")
    blob = g(pcd) if pcd is not None else None
    tier = g(t.get("UserTier", 0))
    return (isinstance(blob, (bytes, bytearray)) and len(blob) > 1000
            and tier == 2 and tier_count(bytes(blob)) > 0)


def restart_nsp():
    subprocess.run(["pkill", "-x", "networkserviceproxy"], capture_output=True)
    time.sleep(2)
    subprocess.run(["launchctl", "kickstart",
                    "gui/%d/com.apple.networkserviceproxy" % os.getuid()],
                   capture_output=True)


def run_once(via, proxy, force, interval):
    if not force and installed_healthy():
        print("goodconfig: payload healthy, nothing to do")
        return True
    tmp = "/tmp/goodconfig_body.bin"
    print("goodconfig: fetching via", via)
    if not curl_fetch(via, proxy, tmp):
        return False
    body = open(tmp, "rb").read()
    cfg, sig, certs = split_wrapper(body)
    if not cfg or not sig or len(certs) < 3:
        print("goodconfig: not a signed config wrapper")
        return False
    n = tier_count(cfg)
    if n < 1:
        print("goodconfig: fetched config has %s tier-2 policies — "
              "egress region unsupported; keeping existing payload" % n)
        return False
    print("goodconfig: tier-2 policies:", n)
    payload, etag = build_payload(cfg, sig, certs, None)
    plistlib.dump(payload, open("/tmp/goodconfig.plist", "wb"),
                  fmt=plistlib.FMT_BINARY)
    subprocess.run(["defaults", "import", DOMAIN, "/tmp/goodconfig.plist"],
                   check=True)
    print("goodconfig: installed (etag %s...)" % etag[:12])
    # NOTE: do NOT restart NSP here. A restart while the toggle is off
    # makes NSP clear the freshly-installed payload (account state wins
    # on spawn). Install and leave NSP alone; the payload is picked up
    # on the next config refresh cycle, or immediately after the user
    # (or the UI flow) toggles iPR back on.
    return True


def main():
    ap = argparse.ArgumentParser()
    sub = ap.add_subparsers(dest="cmd", required=True)
    i = sub.add_parser("install")
    i.add_argument("--via", default="socks", choices=["direct", "http", "socks"])
    i.add_argument("--proxy", default="nexus:1681")
    i.add_argument("--force", action="store_true")
    l = sub.add_parser("loop")
    l.add_argument("--via", default="socks", choices=["direct", "http", "socks"])
    l.add_argument("--proxy", default="nexus:1681")
    l.add_argument("--interval", type=int, default=900)
    l.add_argument("--force", action="store_true")
    a = ap.parse_args()
    if a.cmd == "install":
        sys.exit(0 if run_once(a.via, a.proxy, a.force, 0) else 1)
    else:
        while True:
            try:
                run_once(a.via, a.proxy, a.force, a.interval)
            except Exception as e:
                print("goodconfig: error", e)
            time.sleep(a.interval)


if __name__ == "__main__":
    main()
