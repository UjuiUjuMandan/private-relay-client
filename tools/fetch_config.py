#!/usr/bin/env python3
"""Fetch, verify, and dump the iCloud Private Relay config.

Usage:
  python3 tools/fetch_config.py [--out DIR] [--url URL] [--client-info STR]

- GET https://mask-api.icloud.com/v6_2/fetchConfigFile (no auth required).
- Verify wrapper: field1 = config pb, field2 = ECDSA-P256/SHA256 sig, field3* = DER certs.
- Dump parsed servers (URL, vendor, pin SPKI, blind-sig RSA key) as JSON.

Requires: cryptography (pip install cryptography). No network deps beyond stdlib.
"""
import argparse, base64, json, os, subprocess, sys, urllib.request
from cryptography import x509
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec

DEFAULT_URL = "https://mask-api.icloud.com/v6_2/fetchConfigFile"
DEFAULT_CLIENT_INFO = "<Mac16,6> <macOS;27.2.1;26B131>"


def read_varint(b, i):
    r = s = 0
    while True:
        x = b[i]; i += 1
        r |= (x & 0x7F) << s; s += 7
        if not x & 0x80:
            return r, i


def pb_fields(b):
    """Yield (field_no, wiretype, value) for a protobuf message."""
    i = 0
    while i < len(b):
        tag, i = read_varint(b, i)
        fn, wt = tag >> 3, tag & 7
        if wt == 0:
            v, i = read_varint(b, i)
            yield fn, wt, v
        elif wt == 2:
            l, i = read_varint(b, i)
            yield fn, wt, b[i:i + l]; i += l
        elif wt == 5:
            yield fn, wt, b[i:i + 4]; i += 4
        elif wt == 1:
            yield fn, wt, b[i:i + 8]; i += 8
        else:
            raise ValueError(f"bad wiretype {wt} at {i}")


def spki_info(der):
    from cryptography.hazmat.primitives.serialization import load_der_public_key, Encoding, PublicFormat
    try:
        key = load_der_public_key(der)
    except Exception:
        return None
    if hasattr(key, "curve"):
        return {"type": f"ec-{key.curve.name}", "spki_b64": base64.b64encode(key.public_bytes(Encoding.DER, PublicFormat.SubjectPublicKeyInfo)).decode()}
    nums = key.public_numbers()
    return {"type": f"rsa-{key.key_size}", "spki_b64": base64.b64encode(key.public_bytes(Encoding.DER, PublicFormat.SubjectPublicKeyInfo)).decode(), "n_prefix_hex": format(nums.n, "x")[:16]}


def walk_servers(blob, path=""):
    out = []
    try:
        fields = list(pb_fields(blob))
    except Exception:
        return out
    d = {}
    for fn, wt, v in fields:
        d.setdefault(fn, []).append(v)
    if 2 in d and isinstance(d[2][0], (bytes, bytearray)) and d[2][0].startswith(b"https://") and 6 in d:
        pins = [pin for entry in d.get(3, []) if (pin := spki_info(entry)) is not None]
        srv = {
            "kind": d[1][0] if 1 in d else None,
            "url": d[2][0].decode(),
            "vendor": d[6][0].decode() if isinstance(d[6][0], bytes) else str(d[6][0]),
            "pin_tls": pins[0] if pins else None,
            "alternate_tls_pins": pins[1:],
            "token_key": spki_info(d[4][0]) if 4 in d else None,
            "protocol": d[9][0].decode() if 9 in d and isinstance(d[9][0], bytes) else None,
            "preferred_path": d[8][0].decode() if 8 in d and isinstance(d[8][0], bytes) else None,
        }
        out.append(srv)
        return out
    for fn, wt, v in fields:
        if wt == 2 and isinstance(v, (bytes, bytearray)):
            out += walk_servers(v, f"{path}f{fn}/")
    return out


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--url", default=DEFAULT_URL)
    ap.add_argument("--client-info", default=DEFAULT_CLIENT_INFO)
    ap.add_argument("--out", default="config")
    ap.add_argument("--from-file", help="read wrapper pb from file instead of fetching")
    ap.add_argument("--insecure-skip-region-check", action="store_true", help="unused placeholder")
    args = ap.parse_args()

    os.makedirs(args.out, exist_ok=True)
    if args.from_file:
        body = open(args.from_file, "rb").read()
        print(f"read {len(body)} bytes from {args.from_file}", file=sys.stderr)
    else:
        req = urllib.request.Request(args.url, headers={
            "User-Agent": "Config/1.0 CFNetwork/3820.400.1 Darwin/25.4.0",
            "X-Mask-Client-Info": args.client_info,
            "X-Mask-Fetch-Reason": "periodic",
            "Accept": "*/*",
        })
        with urllib.request.urlopen(req, timeout=30) as r:
            body = r.read()
            print(f"HTTP {r.status}, {len(body)} bytes", file=sys.stderr)
    fields = list(pb_fields(body))
    cfg = next(v for fn, wt, v in fields if fn == 1 and wt == 2)
    sig = next(v for fn, wt, v in fields if fn == 2 and wt == 2)
    certs = [v for fn, wt, v in fields if fn == 3 and wt == 2]
    assert cfg[:2] == b"\x08\x01", "unexpected config pb header"

    leaf = x509.load_der_x509_certificate(certs[0])
    pub = leaf.public_key()
    pub.verify(sig, cfg, ec.ECDSA(hashes.SHA256()))
    print(f"signature VERIFIED: {leaf.subject.rfc4514_string()}", file=sys.stderr)

    open(os.path.join(args.out, "wrapper.pb"), "wb").write(body)
    open(os.path.join(args.out, "config.pb"), "wb").write(cfg)
    open(os.path.join(args.out, "signature.der"), "wb").write(sig)
    for n, c in enumerate(certs):
        open(os.path.join(args.out, f"cert{n}.der"), "wb").write(c)

    servers = walk_servers(cfg)
    with open(os.path.join(args.out, "servers.json"), "w") as f:
        json.dump(servers, f, indent=2)
    for s in servers:
        pin = s["pin_tls"]["spki_b64"][:24] if s["pin_tls"] else "-"
        key = "yes" if s["token_key"] else "-"
        print(f"  kind={s['kind']} vendor={s['vendor']:<10} {s['url']}  pin={pin}… tokenkey={key}")
    print(f"wrote {args.out}/wrapper.pb config.pb signature.der cert*.der servers.json", file=sys.stderr)


if __name__ == "__main__":
    main()
