#!/usr/bin/env python3
"""install_cn_stub.py — manually force the native "Not Supported" state.

Fetches the config DIRECT (no proxy → CN egress), so mask-api returns
the region-locked stub (0 tier-2 policies), and installs it with the
exact payload builder the goodconfig flow uses. NSP validates it (it
is genuinely Apple-signed) and settles in "Subscriber Unsupported
Region" — the native pre-fix state that PrivateRelayFix exists to fix.

Run with relayd STOPPED, or its self-heal loop reinstalls the good
config within seconds:
    launchctl bootout gui/$(id -u)/relayd
    python3 install_cn_stub.py

Kill any live divert FIRST (a pin-era kernel session is orphaned by
the SIGTERM and would keep diverting): mode=off reload of relayd does
the account-safe kill, then bootout, then this script.
"""
import os
import plistlib
import subprocess
import sys
import time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import goodconfig as gc


def verify(cfg, sig, leaf):
    open("/tmp/cn_leaf.der", "wb").write(leaf)
    pub = subprocess.run(
        ["openssl", "x509", "-inform", "DER", "-in", "/tmp/cn_leaf.der",
         "-pubkey", "-noout"], capture_output=True).stdout
    open("/tmp/cn_pub.pem", "wb").write(pub)
    open("/tmp/cn_sig.bin", "wb").write(sig)
    open("/tmp/cn_cfg.bin", "wb").write(cfg)
    r = subprocess.run(
        ["openssl", "dgst", "-sha256", "-verify", "/tmp/cn_pub.pem",
         "-signature", "/tmp/cn_sig.bin", "/tmp/cn_cfg.bin"],
        capture_output=True, text=True)
    return "Verified OK" in r.stdout


def main():
    tmp = "/tmp/cn_stub_body.bin"
    print("fetching DIRECT (no proxy — CN egress)…")
    if not gc.curl_fetch("direct", "", tmp):
        sys.exit("direct fetch failed")
    cfg, sig, certs = gc.split_wrapper(open(tmp, "rb").read())
    if not cfg or not sig or len(certs) < 3:
        sys.exit("not a signed config wrapper")
    n = gc.tier_count(cfg)
    print("tier-2 policies:", n)
    if n >= 1:
        sys.exit("direct fetch returned a USABLE config (egress region "
                 "supported?) — refusing to install")
    if not verify(cfg, sig, certs[0]):
        sys.exit("signature verification failed")
    print("signature: Verified OK (region-locked stub confirmed)")

    # SIGTERM NSP first so its exit-flush lands BEFORE the import.
    subprocess.run(["pkill", "-x", "networkserviceproxy"], capture_output=True)
    time.sleep(3)
    payload, etag = gc.build_payload(cfg, sig, certs, None)
    plistlib.dump(payload, open("/tmp/cn_stub.plist", "wb"),
                  fmt=plistlib.FMT_BINARY)
    subprocess.run(["defaults", "import", gc.DOMAIN, "/tmp/cn_stub.plist"],
                   check=True)
    print("installed region-locked stub (etag %s…)" % etag[:12])
    subprocess.run(
        ["launchctl", "kickstart",
         "gui/%d/com.apple.networkserviceproxy" % os.getuid()],
        capture_output=True)
    print("NSP restarted — expect 'Subscriber Unsupported Region'")


if __name__ == "__main__":
    main()
