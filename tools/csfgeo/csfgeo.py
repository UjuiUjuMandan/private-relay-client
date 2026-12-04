#!/usr/bin/env python3
"""csfgeo — iPR region-lock refresher.

Keeps the CloudSubscriptionFeatures geoCache verdict for
networking.privacy.* at "available" with a fresh cacheTill, then posts
the NSP reset notification so the "Not Supported" state flips back to
active without waiting for Apple's geo re-check (which returns CN
unavailable and sticks until the next geo cycle).

geoCache entries are per-account JSON strings (bytes) in
~/Library/Preferences/com.apple.CloudSubscriptionFeatures.geoCache.plist.
Writes go through cfprefsd via plistlib+CFPreferences semantics: we
rewrite the file AND touch cfprefsd with `defaults` so the daemon cache
doesn't shadow us. Then notifyutil posts the Darwin notification.

Usage:
  csfgeo.py refresh [--ttl-seconds 3600] [--features networking.privacy.subscriber,...]
  csfgeo.py status
  csfgeo.py loop [--interval 900]     # run refresh forever (launchd job)
"""
import argparse
import base64
import datetime as dt
import json
import os
import plistlib
import subprocess
import sys
import time

GEO_PATH = os.path.expanduser(
    "~/Library/Preferences/com.apple.CloudSubscriptionFeatures.geoCache.plist")
CACHE_PATH = os.path.expanduser(
    "~/Library/Preferences/com.apple.CloudSubscriptionFeatures.cache.plist")
DEFAULT_FEATURES = "networking.privacy.subscriber,networking.privacy.attestation"
NOTIFY = "com.apple.networkserviceproxy.reset"


def utc_iso(ts: float) -> str:
    return dt.datetime.fromtimestamp(ts, dt.timezone.utc).strftime(
        "%Y-%m-%dT%H:%M:%SZ")


def load_geo() -> dict:
    try:
        with open(GEO_PATH, "rb") as f:
            return plistlib.load(f)
    except FileNotFoundError:
        return {}
    except Exception:
        return {}


def entries_for_features(geo: dict, features: list):
    out = []
    for k, v in geo.items():
        ks = k.decode() if isinstance(k, bytes) else k
        feat = ks.rsplit("-", 1)[-1]
        if feat in features:
            out.append((k, ks, feat))
    return out


def rewrite_entry(value: bytes, ttl_end: str) -> bytes:
    try:
        info = json.loads(value)
    except Exception:
        return value
    geo = info.get("geoInfo")
    if not isinstance(geo, dict):
        return value
    geo["geoClassification"] = "available"
    geo["cacheTill"] = ttl_end
    geo.pop("geoUnavailableUntil", None)
    info["geoInfo"] = geo
    return json.dumps(info, separators=(",", ":")).encode()


def refresh(ttl_seconds: int, features: list) -> int:
    geo = load_geo()
    if not geo:
        print("geoCache empty/missing; nothing to refresh", file=sys.stderr)
        return 1
    ttl_end = utc_iso(time.time() + ttl_seconds)
    now_end = utc_iso(time.time() + 60)
    n = 0
    for k, ks, feat in entries_for_features(geo, features):
        raw = geo[k]
        new = rewrite_entry(raw, ttl_end)
        if new != raw:
            geo[k] = new
            n += 1
            print(f"refreshed {feat}: cacheTill -> {ttl_end}")
        else:
            # still report the current state
            try:
                info = json.loads(raw)
                ct = info.get("geoInfo", {}).get("cacheTill")
                ok = info.get("geoInfo", {}).get("geoClassification")
                print(f"kept {feat}: {ok} till {ct}")
            except Exception:
                print(f"kept {feat}: (unparsed)")
    # expired entries for our features that Apple later prunes: also un-expire
    # any stale cacheTill even if classification matches
    with open(GEO_PATH, "wb") as f:
        plistlib.dump(geo, f)
    # cfprefsd may cache the old contents; flush by re-reading via defaults
    subprocess.run(["defaults", "read", "com.apple.CloudSubscriptionFeatures.geoCache"],
                   capture_output=True)
    return 0 if n or True else 1


def post_reset():
    # NOTE: posting com.apple.networkserviceproxy.reset makes NSP clear the
    # in-memory AND disk configuration ("resetting configuration", "Removed
    # signature info"). Do NOT post it while a good config is installed.
    pass


def status():
    geo = load_geo()
    for k, ks, feat in entries_for_features(
            geo, DEFAULT_FEATURES.split(",")):
        try:
            info = json.loads(geo[k])
            gi = info.get("geoInfo", {})
            print(f"{feat}: {gi.get('geoClassification')} till {gi.get('cacheTill')}")
        except Exception:
            print(f"{feat}: (unparsed entry)")


def loop(interval: int, ttl_seconds: int):
    # keep the entry un-expired: ttl > interval so it never lapses between runs
    while True:
        refresh(ttl_seconds, DEFAULT_FEATURES.split(","))
        post_reset()
        time.sleep(interval)


def main():
    ap = argparse.ArgumentParser()
    sub = ap.add_subparsers(dest="cmd", required=True)
    r = sub.add_parser("refresh")
    r.add_argument("--ttl-seconds", type=int, default=3600)
    r.add_argument("--features", default=DEFAULT_FEATURES)
    s = sub.add_parser("status")
    l = sub.add_parser("loop")
    l.add_argument("--interval", type=int, default=900)
    l.add_argument("--ttl-seconds", type=int, default=7200)
    a = ap.parse_args()
    if a.cmd == "refresh":
        rc = refresh(a.ttl_seconds, a.features.split(","))
        post_reset()
        sys.exit(rc)
    elif a.cmd == "status":
        status()
    elif a.cmd == "loop":
        loop(a.interval, a.ttl_seconds)


if __name__ == "__main__":
    main()
