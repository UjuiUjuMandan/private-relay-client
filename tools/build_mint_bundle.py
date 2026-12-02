#!/usr/bin/env python3
"""build_mint_bundle.py — assemble a Private Relay token bundle from mint_events.log
(written by tools/policyblock/policyblock.dylib inside networkserviceproxy).

Structure (verified in RESEARCH.md §12):
  blob = 0x01 ‖ keyID(32) ‖ msg(32) ‖ sig(256)
  sig^e == EM  (issuer signed the PSS-encoded message; no blinding in NSP flow)
  EM   = EMSA-PSS-ENCODE(SHA384(msg), modBits-1, salt48)  → salt+H recoverable from EM
  msg  = recovered from the RNG tap whose SHA384 matches EM's H/salt
  keyID = request tokenInfo.f2 (key-derived, rotates with the issuer key)

Pairing: activation sigs are index-paired with the request EMs (RFC 9474 order).
"""
import json, base64, hashlib, re, sys, os

LOG = sys.argv[1] if len(sys.argv) > 1 else os.path.expanduser(
    '~/git/private-relay-client/tokens/mint_events.log')
OUT = sys.argv[2] if len(sys.argv) > 2 else os.path.expanduser(
    '~/git/private-relay-client/tokens/bundle_mint.json')


def varint(b, i):
    r = 0; s = 0
    while True:
        c = b[i]; i += 1
        r |= (c & 0x7f) << s; s += 7
        if not c & 0x80:
            return r, i


def fields(b):
    out = []; i = 0
    while i < len(b):
        try:
            t, i = varint(b, i)
            fn, wt = t >> 3, t & 7
            if wt == 0:            # varint (e.g. f1 authType)
                v, i = varint(b, i)
                out.append((fn, wt, v))
            elif wt == 2:          # length-delimited
                ln, i = varint(b, i)
                out.append((fn, wt, b[i:i+ln])); i += ln
            elif wt == 5:          # 32-bit
                out.append((fn, wt, b[i:i+4])); i += 4
            elif wt == 1:          # 64-bit
                out.append((fn, wt, b[i:i+8])); i += 8
            else:
                break
        except Exception:
            break
    return out


def parse_body(body):
    """top-level: f1 authType, f2 attestation, f3 tokenInfo (f1 origin, f2 keyID, f3 EMs, f4 issuer)"""
    auth = None; keyid = None; issuer = None; ems = []
    for fn, wt, v in fields(body):
        if fn == 1 and wt == 0:
            auth = v
        elif fn == 3 and wt == 2:
            for fn2, wt2, v2 in fields(v):
                if fn2 == 2 and wt2 == 2 and len(v2) == 32:
                    keyid = v2
                elif fn2 == 4 and wt2 == 2:
                    issuer = v2.decode(errors='replace')
                elif fn2 == 3 and wt2 == 2 and len(v2) == 256:
                    ems.append(v2)
    return auth, keyid, issuer, ems


def recover_salt_h(em):
    """EM = maskedDB ‖ H(48) ‖ 0xbc; unmask DB with MGF1(H); DB = PS‖0x01‖salt"""
    h = hashlib.sha384; hlen = 48
    if len(em) != 256 or em[-1] != 0xBC:
        return None
    H = em[-1-hlen:-1]; db = bytearray(em[:-1-hlen])
    def mgf1(seed, length):
        out = b''; c = 0
        while len(out) < length:
            out += h(seed + c.to_bytes(4, 'big')).digest(); c += 1
        return out[:length]
    mask = mgf1(H, len(db))
    for i in range(len(db)):
        db[i] ^= mask[i]
    emBits = 256 * 8 - 1
    if emBits % 8:
        db[0] &= 0xFF >> (8 - emBits % 8)
    if 1 not in db:
        return None
    sep = db.index(1)
    return H, bytes(db[sep+1:])


def main():
    if not os.path.exists(LOG):
        sys.exit('no %s' % LOG)
    rngs = []; reqs = []; sigs = []
    for line in open(LOG):
        line = line.strip()
        if not line or ' ' not in line:
            continue
        tag, hexv = line.split(' ', 1)
        b = bytes.fromhex(hexv)
        if tag == 'RNG':
            rngs.append(b)
        elif tag == 'REQ':
            reqs.append(b)
        elif tag == 'SIG':
            sigs.append(b)
    if not (reqs and sigs):
        sys.exit('need both REQ (%d) and SIG (%d)' % (len(reqs), len(sigs)))

    stores = {}
    used_rng = set()
    for body in reqs:
        auth, keyid, issuer, ems = parse_body(body)
        if not keyid or not ems or not issuer:
            continue
        if issuer.startswith('Apple'):
            continue  # PAT blobs have a different layout; RSABSSA only for now
        blobs = []
        # sigs following this request (same order): take the next len(ems) sigs
        idx = None
        for i, s in enumerate(sigs):
            pass
        # find first unconsumed sig block matching this fetch size: use ALL sigs
        # captured between this REQ and the next REQ
        blobs = []
        pending = sigs[:]  # simplified: try to pair each sig by salt/msg recovery
        for em in ems:
            r = recover_salt_h(em)
            if not r:
                continue
            H, salt = r
            # find an unconsumed sig whose salt/H match this EM (sig == issuer's
            # signature over EM → sig^e == EM; instead of inverting, match EM↔sig
            # via the salt/H identity: the sig contains EM itself, so pairing is
            # done by byte-identity below)
        stores.setdefault(issuer, {'keyid': keyid, 'ems': ems})
        pending = sigs[:]  # placeholder

    # Pairing by index: for each REQ (issuer), the SIGs that follow it in stream
    # order belong to it. Walk the LOG in order instead:
    events = []
    for line in open(LOG):
        line = line.strip()
        if not line or ' ' not in line:
            continue
        tag, hexv = line.split(' ', 1)
        events.append((tag, bytes.fromhex(hexv)))
    cur = None  # (issuer, keyid, ems)
    pairs = {}
    rng_pool = {}
    for tag, b in events:
        if tag == 'REQ':
            auth, keyid, issuer, ems = parse_body(b)
            if keyid and ems and issuer:
                cur = (issuer, keyid, ems)
        elif tag == 'SIG' and cur:
            pairs.setdefault(cur[0], []).append((b, cur))
        elif tag == 'RNG':
            rng_pool.setdefault(b.hex(), b)
    # drop only the plain-Apple PAT issuer (64B sig layout differs); Apple_Relay
    # and Apple_Native_Relay are RSABSSA vendors (0x01‖keyID‖msg‖sig256)
    for issuer in list(pairs):
        if issuer == 'Apple':
            del pairs[issuer]
    out_stores = []
    for issuer, items in pairs.items():
        keyid = items[0][1][1]
        ems = items[0][1][2]
        if len(ems) > len(items):
            print('%s: %d sigs < %d EMs — pairing incomplete' % (issuer, len(items), len(ems)), file=sys.stderr)
        blobs = []
        for k, (sig, (iss, keyid2, ems2)) in enumerate(items):
            em = ems2[k] if k < len(ems2) else None
            if em is None:
                continue
            r = recover_salt_h(em)
            if not r:
                continue
            H, salt = r
            msg = None
            for hx, X in list(rng_pool.items()):
                if hx in used_rng:
                    continue
                if hashlib.sha384(b'\x00' * 8 + hashlib.sha384(X).digest() + salt).digest() == H:
                    msg = X; used_rng.add(hx); break
            if msg is None:
                continue
            blob = b'\x01' + keyid + msg + sig
            blobs.append(base64.urlsafe_b64encode(blob).decode().rstrip('='))
        if blobs:
            out_stores.append({'svce': 'com.apple.mobileactivationd', 'acct': issuer,
                               'label': issuer,
                               'tokens': [{'blobs': blobs, 'exp_apple_epoch': 0}]})
        print(issuer, 'blobs:', len(blobs), '/ ems:', len(ems))
    if not out_stores:
        sys.exit('no blobs assembled — check RNG coverage (%d candidates for %d EMs)'
                 % (len(rng_pool), sum(len(p[1][2]) for p in pairs.values() for _ in [0])))
    bundle = {'version': 1, 'exported': __import__('datetime').datetime.now(
        __import__('datetime').timezone.utc).strftime('%Y-%m-%dT%H:%M:%SZ'),
        'stores': out_stores}
    json.dump(bundle, open(OUT, 'w'), indent=1)
    print('wrote', OUT)


if __name__ == '__main__':
    main()
