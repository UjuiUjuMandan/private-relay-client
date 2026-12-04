# iCloud Private Relay (iPR) — protocol notes

Reverse-engineering notes for an unofficial iPR client (MASQUE) — the iPR
sibling of [`usque`](https://github.com/Diniboy1123/usque) (Cloudflare WARP)
and [`firefox-vpn-client`](https://github.com/UjuiUjuMandan/firefox-vpn-client)
(Firefox VPN). Facts marked **verified live** were measured on this machine
(macOS 26.6, arm64) unless noted.

Sources: live probing (config fetch, TLS/QUIC probes, dyld shared-cache
strings), `NetworkServiceProxy.framework` + `/usr/libexec/networkserviceproxy`
strings, Kiesel & Classen *"Privacy Promises Unmasked"* (MobiHoc '25,
[doi:10.1145/3704413.3764416](https://doi.org/10.1145/3704413.3764416) —
architecture independently confirmed),
[tdrkDev/PrivateRelayFix](https://github.com/tdrkDev/PrivateRelayFix)
FINDINGS.md, net4people/bbs#87 + gfw.report, Apple's own docs.


## 1. Endpoints (live-verified + daemon strings)

| Purpose | Host / path | Notes |
| --- | --- | --- |
| Config fetch | `GET https://mask-api.icloud.com/v6_2/fetchConfigFile` | **no auth needed** (confirmed live; HPI too). Older versions v3_6…v5_1, version from `NSPDefaults` |
| Config fetch fallback | `gateway.icloud.com/mask-api/` | from daemon strings |
| Auth tokens (blind-sig issuance) | `https://mask-api.icloud.com/prod/v1/fetchAuthTokens` | from config pb; needs `X-Mask-Subscription-Token` JWT + BAA |
| Token attestation | `https://attester.gateway.icloud.com/token-request` | BAA (Secure Enclave device cert) |
| Preferred path (per vendor) | `https://mask-api.icloud.com/v1/fetchPreferredPath/{CloudFlare,Fastly}?etag=…` | from config |
| Relay ingress (H3/QUIC) | `mask.icloud.com:443`, `mask-ic1.icloud.com:443` | Akamai/Apple edge |
| Relay ingress (H2 fallback) | `mask-h2.icloud.com:443` | Apple edge 17.248.0.0/14. **Never dialed in practice**: with h3 fully blocked (nft saddr UDP 443+2495 drop) the client hard-fails (`error 1301 from WebKit.Networking for MultiHop agent`), NSP retries QUIC only — this macOS build has no h2 data-plane fallback. Real fallback semantics = h3→h2 on the same port of a vendor edge (proven: `us-pst.exp.fastly-masque.net:2495` accepts h2 CONNECT) |
| Path probing | `probe.icloud.com`, `netcts.cdn-apple.com`, `pong.icloud.com/probe` | |
| Egress (from config) | `cp4.cloudflare.com:443`, `apple-relay.cloudflare.com`, `apple-relay.fastly-edge.com`, `apple-relay.akamaized.net`, `apple-relay.apple.com`, `apple-carry-relay.{cloudflare,fastly-edge}.com`, `a.tthr.apple.com`, `q1.<region>.gh-g.v1.akaquill.net:443` (Akamai per-geohash) | |
| ODoH | `https://odoh.cloudflare-dns.com/dns-query`, target `/?targethost=apple.ohttp.cloudflare-dns.com&targetpath=/gateway` | from config |

Config-fetch request headers (HPI paper, verified format live):
- `X-Mask-Client-Info: <MacModel> <macOS;XX.Y;ZZZZZ>`
- `X-Mask-Fetch-Reason: periodic` (also: user toggle, outage…)
- `X-Mask-Subscription-Token: <JWT ES384>` — optional; server answers without it
- Region is decided **server-side from source IP** at city granularity; `Client-Region:` header is ignored (PrivateRelayFix measured this).

## 2. Config format

Response = protobuf "signed wrapper":
- field 1: config protobuf (`NSPConfiguration` as archived by NSP; blob starts `08 01 10 01 2a…`)
- field 2: ECDSA signature (DER), over field-1 bytes
- field 3 (repeated): DER certificate chain

Verified live with openssl/cryptography: **ECDSA P-256 / SHA-256** over field 1, leaf cert `CN=com.porcupine.config.signing.prod, O=Apple Inc.` → `Apple System Integration CA 4` → `Apple Root CA - G3`. Leaf rotates (NotBefore Jan 2026 on current fetch).

Inner config protobuf (field numbers from live decode; names guessed from class list):
```
f1,f2: varints (version-ish)
f5: main message
  token section:
    f2: fetchAuthTokens URL
    f3: attester URL
    f5: captcha domains (challenges.cloudflare.com, hcaptcha.com, recaptcha.net, challenges.forter.com, challenges.captcha-go.com)
    f7: per-vendor token config (tis.gateway.icloud.com / rts.gateway… / itunes token services;
        contains RSA blind-sig public keys + validity timestamps + key IDs)
  proxy servers (repeated msg):
    f1: kind (1 Apple ingress, 2 Akamai ingress?, 3 …)  # TBD, correlate vendor/hop
    f2: URL, e.g. https://mask.icloud.com:443 / https://cp4.cloudflare.com:443
    f3: SPKI DER, EC P-256  ← TLS pin (raw public key) for this proxy
    f4: SPKI DER, RSA-2048 RSASSA-PSS ← blind-signature public key (token key) for this vendor
    f6: vendor string ("Apple", "CloudFlare", "Fastly", "Akamai")
    f8: preferred-path config URL (etag)
    f9: "RFC9298"  ← CONNECT-UDP
    f14: domain + CIDR filter list (vendor infra domains)
    f16,f17: flags
  ODoH config: DoH URLs + ohttp gateway templates
f6: short blobs, f7: policy tier maps (tier-1/tier-2 conditions; tier2=0 ⇒ "Subscriber Unsupported Region" in native daemon)
```

NSP classes seen in cache: `NSPPrivacyProxyConfiguration`, `NSPPrivacyProxyProxyInfo`,
`NSPPrivacyProxyTokenKey`, `NSPPrivacyProxyTokenActivationQuery/Response`,
`NSPPrivacyProxyAuthenticationInfo`, `NSPPrivacyProxyBAAValidation`,
`NSPPrivacyProxyObliviousHTTPConfig`, `NSPConfigurationSignatureInfo`,
`NSPPrivacyProxyPolicyTierMap`, `NSPPrivateAccessToken{Fetcher,Challenge,Request,Response,ClientState}`.

## 3. Auth model (tokens)

Apple overview: anonymous tokens from RSA blind signatures, daily rotation, double-spend
checks, BAA device attestation before issuance, rate limited.

HPI paper (client flow):
- `RSABSSATokenBlinder`: generate N random messages + blinding factor per proxy vendor
- POST blinded messages to `fetchAuthTokens` with `X-Mask-Subscription-Token` JWT + BAA data
- response: unblinded signatures + expiry (per vendor)
- token = `1 || keyID || message || signature`
- tokens stored in Keychain; deleting + restarting `networkserviceproxy` re-mints
- tokens are sent on CONNECT to each hop; **tokens stay valid for the whole HTTP session**
  (Apple claims single-use; measured: reusable within one session, invalidated on session close)
- geolocation: region-specific tokens; **no plausibility check** — token from country X works
  on egress in country Y

Redemption on the wire (from dyld cache strings in NSP/Network.framework):
- `Proxy-Authorization` header present in NSP context; scheme strings `PrivateToken`,
  `token-key`, `issuer-request-uri`, `token-type`, `challenge` → RFC 9577-style
  Privacy Pass redemption: `Proxy-Authorization: PrivateToken token=…, key_id=…`
  (exact wire value still TBD — capture needed)
- Proxy first answers CONNECT with a challenge (`WWW-Authenticate`/`Proxy-Authenticate`
  carrying `challenge=…, token-key=…, issuer-request-uri=…`), client then redeems.
- `NSPPrivateAccessTokenFetcher` mints via AppleMediaServices (AMS mediaToken, Mescal
  attestation) — i.e. current macOS folds relay auth into Private Access Token infra;
  legacy path is the RSABSSA `fetchAuthTokens` API still present in config.

Off-device strategy (two phases):
1. **Phase 1 (this machine, iCloud+ subscribed):** harvest OS-minted tokens (Keychain,
   service names around `networkserviceproxy`/`activatedTokenList`) and/or capture
   redemption headers from live NSP traffic. HPI proved extract+inject works, reusable
   per session.
2. **Phase 2 (self-mint):** reimplement `fetchAuthTokens` blinding. Needs:
   - `X-Mask-Subscription-Token` JWT (ES384, iss `apple.cloud.subscriptions.p68`,
     accountId DSID, deviceId UDID) — minted by `AppleIDSettings` via
     `p*-acsegateway.icloud.com`
   - BAA attestation data (Secure Enclave device cert) — **hard off-device**;
     may be possible to borrow NSP's own attestation via XPC or skip if server doesn't
     enforce (paper: tokens were minted even without iCloud+ subscription!)

## 4. MASQUE data plane

- Ingress: HTTP/3 over QUIC :443 (ALPN h3), 3 cipher suites only, TLS 1.3.
  Client validates server **raw public key** (SPKI from config f3) instead of chain
  (same as usque's `PrepareTlsConfig` pattern).
- Fallback: HTTP/2 extended CONNECT over TCP to `mask-h2.icloud.com:443`.
- Methods: `CONNECT` (TCP), `CONNECT-UDP` (RFC 9298, `/.well-known/masque/udp/{host}/{port}/`),
  `proxy-quic-forwarding: ?1` (QUIC-aware proxying draft; config says RFC9298),
  headers seen in Network.framework: `Proxy-Config-Epoch`, `Datagram-Flow-Id`,
  `Connect-UDP-Bind`, `Client-Connection-Id`, `Server-Connection-Id`, `Capsule-Protocol`.
- Two hops, each its own TLS ("onion" = TLS1(TLS2(payload))):
  client → ingress CONNECT (token hop1) → egress CONNECT (token hop2) → origin.
  HPI client: plain nested CONNECT over H2 works; no special onion crypto.
- Egress choice: client picks egress by truncated geohash from ingress (4-char, e.g.
  `vcg0`, `vcfc`, `ucfv`); Akamai has per-geohash egress hostnames
  (`q1.de-cet.gh-g.v1.akaquill.net`).

---

# Part II — The macOS side: keychain, NSP internals, redemption

## 5. Client architecture (final shape)

`relayd` (Rust, `src/`) — one daemon, one launchd job:

```
src/socks.rs       SOCKS5 front-end (CONNECT + UDP ASSOCIATE)
src/masque.rs      MASQUE dialer: h2 TCP + h3/QUIC, single-hop and
                   chained two-hop (Apple ingress → CDN egress)
src/tls.rs         RFC 7250 RPK TLS + vendored-rustls ClientHello mimicry
src/tokens.rs      token bundle (tokens/bundle.json)
src/config.rs      servers.json (vendor edges + RPK pins)
src/daemon.rs      policy watcher ([policy].mode) + goodconfig schedule
src/goodconfig.rs  config fetch → ECDSA verify → install (own-SOCKS route)
src/payload.rs     NSPConfiguration/NSPSignatureInfo archive builder
src/bplist.rs      binary-plist reader/writer (roundtrip-verified)
src/conf.rs        config.toml
```

Token store decode (python, working): hex → bplist → NSPToken{tokenArray, expiration}
→ blob = `ver‖keyID(32)‖msg(32)‖sig(256)` (CF) / `0x0002‖keyID(32)‖…‖sig(256)` (Apple).

Milestones:
1. ✅ fetch+verify+dump config
2. ✅ RPK TLS to ingress + egress
3. ✅ h2 frames to ingress (401 flow understood)
4. ✅ NSPToken decode from Keychain
5. ✅ redemption header format (§8)
6. ✅ two-hop tunnel + SOCKS5 front
7. ✅ daemon mode: policy watcher + goodconfig installer

## 6. The macOS side: keychain, NSP internals, framing

### Tokens extracted from Keychain

- Stores: `com.apple.NetworkServiceProxy.ProxyToken`, accounts = config vendor names
  (`Apple`, `Apple_2`, `Apple_Relay`, `CloudFlare`, `CloudFlare_OHTTP_Relay`,
  `CloudFlare_OHTTP_Relay_Carry`, `Fastly_OHTTP_Relay`) + `PrivateAccessTokens.Tokens`
  (Cloudflare PAT issuer `dap.pat-issuer.cloudflare.com-dap-leader-apple-01/02-china`).
- Extraction: `security find-generic-password -a <acct> -s <svc> -w` — works ONLY with
  user-approved keychain ACL (prompts; password = hex text). chainbreaker offline fails
  (KDF fine on test keychain, login keychain items all "invalid" even with unlock →
  don't bother). `set-key-partition-list -S tool:,apple:` + per-item prompts = the path.
- Secret = hex text → binary **bplist NSKeyedArchiver** of `NSMutableArray<NSPToken>`:
  each NSPToken = {tokenArray: [NSData], tokenExpirationDate (Apple epoch), salts,
  pairedTokenAccount}. Decoded samples: `/tmp/iprtok/dec/*.plist`.
- Token blobs:
  - CloudFlare: 321 B = `0x01 ‖ keyID(32) ‖ message(32) ‖ RSA-2048 sig(256)` (HPI's
    "1‖keyID‖message‖sig"). 18–30 tokens per key generation, 2 generations live.
  - Apple: 354 B = `0x00 0x02 ‖ keyID(32) ‖ (64 B) ‖ sig(256)` — RFC 9577-ish PAT with
    2-byte token type 0x0002.
- keyID does NOT match SHA256 of config f4 SPKI (or modulus) — opaque issuer-assigned ID
  (config f7 has a key list with dates; map TBD).

### Redemption attempts (all failed, header format still unknown)

- cp4 **direct** (RPK TLS ok): `GET` → **407** with `proxy-authenticate: Preshared` and
  `PrivateToken` (no params); plain CONNECT → **401** `www-authenticate: Preshared,
  PrivateToken`; extended CONNECT-UDP → GOAWAY(PROTOCOL_ERROR).
- Tried: `PrivateToken token="…" (b64url+b64), with key-id / key_id / unquoted / bare,
  `Authorization:` / `private-token:` variants, `Preshared token="…"`, `Preshared <b64>`
  (Cloudflare's own doc format for their Preshared scheme), challenge-first two-phase at
  ingress — all 401.
- Ingress (mask-h2): CONNECT (plain + extended) + any token → bare **401
  `proxy-status: error=proxy_internal_response` + `client-geohash` + `client-address`,
  no challenge ever**. Two-phase (401 → re-CONNECT with token) → 401 again.
- Server behavior nondeterministic (occasional GOAWAY PROTOCOL_ERROR / one silent
  timeout when token-only header sent) → LB pool variance; retry logic needed in probes.
- Cloudflare privacypass-ts: client redemption serializes as
  `PrivateToken token=<b64url(token.serialize())>` — no key-id. Their `Preshared` scheme
  doc (`Proxy-Authorization: Preshared <PSK>`) applies to self-hosted proxies, not cp4.

### NSP framework is runtime-loadable (big lever)

`dlopen("/System/Library/PrivateFrameworks/NetworkServiceProxy.framework/NetworkServiceProxy")`
works from any process; all NSP classes visible in ObjC runtime:
- method dumps saved: `research/allmethods.txt` (2732 lines), `research/nspmethods.txt`.
- config classes = protobuf objects (`NSPConfiguration`, `NSPPrivacyProxyProxyInfo`
  (proxyKeyInfos, tokenKeyInfo, tokenChallenge!), `NSPPrivacyProxyAuthenticationInfo`,
  `NSPPrivacyProxyTokenKey` (key/rotation/expiration/tokenType)).
- token plumbing: `NSPPrivateAccessTokenFetcher` (init RSABSSA/ARC/ATHM challenges,
  fetchTokenWithQueue, saveTokenToCache), `NSPServerClient` XPC glue
  (`fetchPrivateAccessTokenWithFetcher:…`, geohash sharing/override settings),
  `PrivacyProxyTokenInfo` (agentTokens/cachedTokens — the Keychain stores).
- **No redemption-header builder found in NSP classes** → it lives in CFNetwork or
  Network.framework (`nw_http_authentication_apply_authorization` has native
  `PrivateToken` scheme).

### Architecture truth + RelayHop PoC

- **The MASQUE data plane runs inside each app**, not NSP. NSP only provisions
  (config fetch, token minting, reporting). Evidence: `Received success indication
  from <app> for MultiHop agent` in NSP logs; NSP holds no relay sockets; Safari's
  WebKit.Networking helper hosts the tunnels; NSP's own http3 transactions are its
  OHTTP/config traffic (`issuer.*`, `callcurb`, ohttp gateways).
- Therefore the redemption header is emitted by **Network.framework** inside the app,
  from credentials the app obtains from NSP. Hooking NSP was never going to show it.
- NSP data plane APIs confirmed: its own fetchAuthTokens POST uses
  **libapple_nghttp2** (h2 to mask-api.icloud.com); OHTTP uses nw http3.
- frida notes (v17, arm64e): `Module.findExportByName` gone (use
  `Module.getGlobalExportByName`); ObjC bridge unbundled; Spawn has no `.path`;
  attaching hardened apps needs `amfi_get_out_of_my_way=0x1` boot-arg;
  WebKit.Networking XPC helper can't be frida-attached even as root
  (`ProcessNotResponding`), even with spawn gating.
- Crash discipline: never `cfstr()` unknown pointers (PAC crash via
  `__CF_IS_OBJC`), never Backtracer.FUZZY on hot paths; NativeFunctions built once.
- `nw_settings_*pqtls*` symbols = post-quantum TLS rollout (red herring, not
  PrivateToken).
- Network.framework h3 encode path: `nw_http3_stream_send_fields` →
  `serialize_fields` → lsqpack (`lsqpack_enc_enc_str`/`push_entry` present but
  not hit ⇒ static+huffman encode via stripped `lsqpack_enc_encode`).
- **RelayHop PoC** (`tools/relaypoc`): public `ProxyConfiguration.RelayHop` API.
  With fake `relay` entitlement (honored under amfi-off) the tool runs but all
  hop variants end `preparing → waiting(EINVAL)` — cause TBD. If fixed, the
  format matrix (`FMT` env: PrivateToken key-id / Preshared / raw / token-only ×
  `HOPS` env: ingress/egress/cp4/chain) can fuzz redemption headers through
  Apple's own stack — and a 200 = working client.

### Where the remaining unknown lives

The exact `Proxy-Authorization` value format. Decisive options:
1. Frida inside a REAL relayed app (Safari WebKit.Networking helper) — blocked:
   helper not frida-attachable (even root + amfi-off); spawn-gating misses XPC.
   Safari MAIN process hooks arm but stay silent (data plane not there).
2. Disassemble CFNetwork/NW `PrivateToken` redemption (extract dylibs with
   `ipsw dyld extract`, Ghidra) — no device changes, hours.
3. Check whether redemption binds to redemptionContext/challenge that cp4 must send
   first per its own protocol (but cp4 sends only scheme names, no params).
4. Ask on net4people bbs #87 / look for newer private studies (HPI artifact withheld).

### Other findings this session

- Config fetch **requires** `X-Mask-User-Tier: SUBSCRIBER_UNLIMITED` header for keyed
  config (else key-stripped). Sample US-PST config saved: `config-us-sub/` (sig verified,
  11 tier-2 policies, all pins+keys).
- FFVPN exit truncates ~32 KB+ bodies; URnetwork fine. RPK TLS + h2 works to ingress
  from both US exits (Fastly + AT&T); `client-geohash` echoes server-side geolocation.
- curl through CFNetwork… n/a; all probes = python hpack frames over
  `openssl s_client -enable_server_rpk` pipes; `tools/socksfwd` = CONNECT-front/SOCKS5-back.
- Native NSP routes its relayed traffic through a local splitter proxy on this machine — i.e.
  system relay currently tunnels via the user's splitter; tokens in Keychain were
  re-minted on demand (mdat).

### h2 to ingress works

Hand-built h2 over RPK TLS (`openssl s_client -enable_server_rpk -quiet` pipe +
hpack-encoded frames) reached `mask-h2.icloud.com:443`:
- Server SETTINGS include `ENABLE_CONNECT_PROTOCOL` (extended CONNECT supported).
- `GET /` → `401`, `proxy-status: error=proxy_internal_response`, plus echoes:
  `client-geohash: "dr5r"` (server-side geolocation of our egress), `client-address: <egress ip>`.
- Extended CONNECT `:protocol=connect-udp` to `cp4.cloudflare.com:443` with the RFC 9298
  template path → same `401` + geohash echo, then RST(NO_ERROR).
- Plain CONNECT (no :protocol) → RST(PROTOCOL_ERROR) — extended CONNECT only.
- **No WWW-Authenticate/Proxy-Authenticate challenge is sent** ⇒ client must arrive with
  the token already in hand; redemption header to be confirmed by replay test.

### Tokens on disk (this Mac, iCloud+ subscribed) — superseded by "Tokens extracted" above

### TLS to relay endpoints = RFC 7250 raw public keys (verified)

`security dump-keychain` shows NSP token stores in the login keychain:
- service `com.apple.NetworkServiceProxy.ProxyToken`, accounts named per config vendor:
  `Apple`, `Apple_2`, `Apple_Relay`, `CloudFlare`, `CloudFlare_OHTTP_Relay`,
  `CloudFlare_OHTTP_Relay_Carry`, `CloudFlare_OHTTP_Relay_Carry_Staging`,
  `Fastly_OHTTP_Relay`
- service `com.apple.NetworkServiceProxy.PrivateAccessTokens.Tokens`:
  `dap.pat-issuer.cloudflare.com-dap-leader-apple-01`, `…-apple-02-china`
- CLI `security find-generic-password -w` reads require keychain ACL approval; from agent
  processes securityd returns `errSecInteractionNotAllowed` — run
  `/tmp/iprtok/extract.sh` from Terminal.app (GUI prompts) to dump secrets to
  `/tmp/iprtok/secret_<acct>.bin`.

- `GET /v6_2/fetchConfigFile` (no auth) → 200, signature **verifies**.
- **KEY DISCOVERY**: anonymous fetches return a config with **all key material stripped**
  (every ProxyServer has empty f3/f4) and no tier-2 policies. Adding header
  `X-Mask-User-Tier: SUBSCRIBER_UNLIMITED` (see PrivateRelayFix fetch-remote.sh) makes the
  server return the FULL config: TLS pins (f3), RSA blind-sig token keys (f4), tier maps.
  Region still comes from egress IP. Verified: US-PST config, 157 KB, sig OK, pins+keys
  present, tier-2 policies = 11. Without the header: 32 KB empty-keys variant.
  Note: fastly-masque (FFVPN) exit truncated the 158 KB body at ~32 KB — use URnetwork for
  large fetches.
- Egress hostnames carry a region geohash tag: `q1.us-pst.gh-g.v1.akaquill.net` (US-PST),
  `q1.cn-cst…` (CN), `us-est.exp.fastly-masque.net` etc. ⇒ geohash prefix 4 chars = region.
- Router tproxy fake-IP range 6.0.0.0/8 is local-router territory, not Apple's. Public DoH shows
  mask.icloud.com → 17.248.174.x/17.248.171.x (Apple) with no HTTPS RR ech hint.

### TLS to relay endpoints = RFC 7250 raw public keys (verified)

- Every vanilla ClientHello (curl/openssl, TLS1.3, ALPN h2, US egress) → `alert 40
  handshake_failure` from `mask-h2.icloud.com:443`.
- `openssl s_client -enable_server_rpk` → **handshake succeeds**: "Server-to-client raw
  public key negotiated", EC P-256 key, TLS_AES_256_GCM_SHA384, ALPN h2. Confirmed on two
  egresses (URnetwork US AT&T, FFVPN Fastly US).
- The presented RPK for `mask-h2.icloud.com` **byte-matches config f3** for the Apple
  ingress entry (`04af1d96…ad8b`). ⇒ client MUST speak RFC 7250 RPK and pin to config f3.
- `cp4.cloudflare.com:443` direct also requires RPK, but its live key ≠ our config's cp4
  pin — expected: real traffic reaches cp4 through the ingress tunnel (hop-2 TLS inside
  hop-1), not directly. Pin from config for both hops.
- Tooling: `tools/socksfwd` (CONNECT-front / SOCKS5-back forwarder) + `openssl s_client
  -enable_server_rpk` is a quick RPK prober. curl/OpenSSL default hellos can't do RPK.

### Stack implication

Client TLS/QUIC stack must support RFC 7250 RPK client-side + custom pin verify:
- Rust: tokio + `boring` (BoringSSL) + `h2` — BoringSSL has the RPK API; tokio-quiche
  (Cloudflare) proves BoringSSL talks to both Apple ingress and CF/Fastly egress.
- OpenSSL 3.2+ CLI works for probes (`-enable_server_rpk`), but Python `ssl` cannot.
- Go quic-go: no RPK upstream — would need a fork; H2-only fallback path could still be Go
  if we swap TLS lib, but H3/QUIC needs the QUIC lib on board. Rust preferred.

### Next probes

1. h2 extended CONNECT to mask-h2 without token → expect 407/challenge carrying
   `PrivateToken challenge=…, token-key=…` (RFC 9577-style) → defines token wire format.
   Doable with `openssl s_client -enable_server_rpk -quiet` + hand-built h2 frames
   (python `h2` lib can serialize HPACK offline).
2. Token harvest from local Keychain (`activatedTokenList`), then replay inside tunnel.
3. H3/QUIC: aioquic can't RPK; use Rust `quinn`+boring fork or capture NSP's own H3 via
   network extension-less sniff on this Mac for parameters (cipher/ALPN/groups).

## 7. Root-attached captures: the authenticated mint request

### Captured (ground truth)
- NSP's **authenticated `fetchAuthTokens` POST** (h2 via libapple_nghttp2, captured via
  frida hook on `nghttp2_submit_request` while NSP ran as root):
  `POST https://mask-api.icloud.com/prod/v1/fetchAuthTokens`, headers include
  `X-Mask-Client-Info: <MacModel> <macOS;XX.Y;ZZZZZ>`,
  `X-Mask-User-Tier: SUBSCRIBER`,
  `X-Mask-Subscription-Token: <ES384 JWT>` (payload truncated — needs 4000-char slice),
  body 10-11 KB (blinded RSABSSA token requests). UA =
  `Transparent%20network%20proxy%20for%20Apple%20system%20services (unknown version) CFNetwork/…`.
- NSP **restarts on network change** (WiFi toggle) — dynamic re-attach required.
- cp4 direct accepts RPK TLS and challenges `Preshared` + `PrivateToken` (407/401);
  every guessed redemption format so far → instant 401 (quoted PrivateToken forms,
  raw token) or silent drop (Bearer/Preshared b64/unquoted forms).

### Architecture (now confirmed)
- NSP = `app-proxy-provider-system` NE provider + coordinator. Runs as user `v` via
  LaunchAgent (but root post-reboot observations — verify per boot). Kernel-diverts
  opted-in app flows; runs the MASQUE client itself (its http3 CONNECT transactions
  with 60-120s durations = data plane), OR delegates to a root sibling — to be pinned
  with root `lsof` during a fresh tunnel build (WiFi toggle + immediate
  `sudo lsof -nP -iUDP -iTCP` diff; look for Apple-relay endpoints and the owner pid).
- Apps (Safari) hold no relay sockets. WebKit.Networking helper = config/CFStrings only.
- Header construction for the tunnel does NOT pass through: libapple_nghttp2 (that's
  h2 issuance only), nw_http_fields API, CFString creators, lsqpack_enc_enc_str /
  push_entry / huff_decode, nw_masque_add_extra_headers_to_request, sec_framer_seal_*.
  ⇒ the h3 CONNECT + token header are built by NSP's own (Swift, symbol-stripped)
  http3 path, likely submitted straight into its QUIC framer.

### Next session plan
1. **Identify tunnel socket owner**: sudo lsof diff during WiFi toggle (root sees all).
2. Attach full suite to THAT process (root attach works everywhere except WebKit.Networking).
3. If still silent: capture `sec_framer_seal_*` (libquic) IN that process — plaintext
   QUIC frames → QPACK-decode offline (implement mini QPACK/huffman decoder; headers
   are static+huffman encodable so lsqpack enc hooks stay silent by design).
4. Capture full JWT: hook nghttp2_submit_request with 4000-char slice; NSP re-issues
   fetchAuthTokens on token low-water — crash NSP (kill -9) + relay re-enable forces
   re-mint + capture.
5. Static RE fallback: `ipsw dyld extract` NetworkServiceProxy → Ghidra → find the
   Swift header builder.

### Reboot hygiene
- Reboots wipe /tmp — tokens + method dumps live in `tokens/` and `research/`.
- NSP wedges ("unknown", untogglable, DNS dead) can result from kill/hook churn —
  reboot clears; avoid killing NSP, use WiFi toggles instead.
- boot-args currently: `amfi_get_out_of_my_way=0x1 -arm64e_preview_abi
  thid_should_crash=0 tss_should_crash=0`; sudoers `99-temp` NOPASSWD for `v`
  (remove when done).

## 8. Redemption format — captured from live traffic

Method: **lldb attach to the WebKit.Networking helper** (frida can't attach to this
XPC helper — `ProcessNotResponding` even as root + amfi off — but lldb can!). Breakpoints:
`nghttp2_submit_request`, `nw_http3_stream_send_fields`, `lsqpack_huff_decode`,
`lsqpack_enc_enc_str`, `nw_masque_add_extra_headers_to_request`,
`nw_masque_get_cached_geohash_value`. Capture artifacts: `research/h3dump.log`,
`research/h2dump.log`.

### The real request (HTTP/3 CONNECT to ingress, per destination):

```
:method: CONNECT
:authority: cp4.cloudflare.com:443
proxy-authorization: PrivateToken token=<b64url unpadded — Apple PAT blob, 354 B,
                       starts 00 02 ‖ keyID ‖ … ‖ sig256>
proxy-authorization: PrivacyToken token=<b64url unpadded — vendor RSABSSA token, 321 B,
                       starts 01 ‖ keyID ‖ message ‖ sig256>
sec-ch-geohash: <4-char geohash>
```

- **Two authorization headers on one request** — one per hop (PrivateToken = Apple
  ingress, PrivacyToken = vendor egress); ingress validates/forwards.
- No `key-id` parameter. Tokens reused across requests within the session.
- `sec-ch-geohash` = server-geolocated 4-char geohash.
- Live tokens rotate (keyIDs observed: 8913660b/7bda8433 → 46d4517c/d090332e within
  hours); fresh ones land in the Keychain stores we can now read silently as root.
- In-flight tokens are consumed with their session — replay after session rebuild
  fails (silence/EOF); use fresh Keychain extraction per attempt.
- `nw_masque_add_extra_headers_to_request` + `enumerate_extra_headers` is where these
  headers enter the request; `nw_masque_get_cached_geohash_value` feeds sec-ch-geohash.

### h2 fallback caveat

mask-h2.icloud.com (h2 ingress, RPK TLS) now closes (EOF) on ANY CONNECT — even
no-auth baselines that previously returned clean 401s. Either ingress state rotated
or h2 fallback demands additional constraints. ⇒ Build the client on **HTTP/3 QUIC**
(the native path), not the h2 fallback.

### Client blueprint (final)

```
1. GET mask-api/v6_2/fetchConfigFile (+SUBSCRIBER_UNLIMITED) → verify sig → parse
2. tokens: read NSPToken stores from Keychain (root security -w, no prompt under
   amfi-off) — Apple blob → PrivateToken header, vendor blob → PrivacyToken header
3. QUIC (quinn/quic-go) to mask.icloud.com:443, ALPN h3, TLS raw-public-key mode
   pinned to config f3 SPKI
4. h3 CONNECT per destination with the two proxy-authorization headers + sec-ch-geohash
5. inner hop TLS to egress (RPK, pinned to egress f3), then normal payload
6. refresh: WiFi/network change rebuilds tunnels; tokens rotate daily via Keychain
```

Remaining unknowns for full parity: exact geohash selection (4-char prefix of
ingress-provided value), QPACK dynamic-table policy (Apple uses static+huffman only),
token usage feedback endpoint.

## 9. Fallback path decoded; first 200 tunnel

### nft blocks (router, applied)
- `udp dport 443 → 17.248.0.0/16 + 2620:149::/32` (Apple ingress h3)
- `udp dport 2495 drop` (Fastly preferred-path h3; TCP 2495 still open)

### Client behavior under blocks (live NSPToken captures via lldb on helper)
1. Apple h3 blocked → client switches to **Fastly preferred-path single-hop**:
   `:authority: <origin>:443` + `priority` + ONE
   `proxy-authorization: PrivacyToken token=<321B b64url>` + `sec-ch-geohash: "wx4f"`
   (geohash quoted; wx4f = SF Bay, matches Fastly US exit; CF token generation
   rotates: 7bda8433 → d090332e → 01f4ce7c within hours).
2. Fastly h3 blocked (UDP 2495) → **TCP/2495 h2** on the same endpoint (same path,
   h2 transport). Custom header path — NOT libapple_nghttp2, NOT nw_http_fields;
   but `lsqpack_enc_enc_str` fires (h3) and masque adders fire in this mode.
3. True `mask-h2` h2 fallback = only reached when Fastly path is fully blocked.

### 🏆 FIRST WORKING TUNNEL (own client!)
`CONNECT api.github.com:443` via `us-pst.exp.fastly-masque.net:2495` (h2, plain TLS,
no RPK needed) with `proxy-authorization: PrivateToken token=<b64url Fastly PAT>`:
- **`:status: 200`, `proxy-status: Fastly; next-hop="172.182.252.137"`**
- Scheme = **PrivateToken** (PrivacyToken → 401 on Fastly). Unquoted b64url, no
  key-id; quoted/key-id variants also 200 (key-id optional).
- Token = `Fastly_OHTTP_Relay` Keychain store (354 B, `00 02`-led PAT blob).
- Unquoted/quoted both accepted; wrong scheme (PrivacyToken) → 401 `content-length:13`.

### Open issues
- Stream closes right after 200 over **h2/TCP-2495** (empty DataReceived + end) —
  endpoint likely h3-only for real forwarding; h3 client probe (aioquic) in flight.
- Same test over h3 = replicate Apple's transport exactly.
- Tokens: Keychain `7bda8433`-gen was stale vs live `01f4ce7c` — live tokens live in
  NSP memory (and PAT UUID refs in PrivateAccessTokens.Tokens); re-extract before
  each attempt or capture from lldb session.
- Keychain read now silent via root `security -w` (amfi off) — no prompts.

### Tools added
- `/tmp/fastly2.py` (format fuzzer), `/tmp/tunneldata2.py` (h2 lib tunnel test),
  `/tmp/h3probe.py` (aioquic h3 probe), `/tmp/llcmds.txt`+`/tmp/bphook.py`
  (lldb breakpoint capture), `/tmp/masque_root*.py` (root frida wrappers).

### Finding: h2 fallback EXISTS — earlier "no fallback" note was WRONG (corrected)

Earlier test (ALL UDP/443+2495 saddr-blocked) showed 1301 errors and no h2 → wrongly
concluded "no h2 fallback". Reality: that full-UDP block just breaks iPR (retry storm).
With only the CDN h3 endpoints blocked (Akamai+Fastly+Apple-ingress UDP 443), the
client **rebuilt tunnels over TCP/443 h2** and carried the full data plane through
them — live proof: 622 MB+ received in one TCP flow to Apple edge
`2403:300:1366:8::5:443` (speedtest through the relay), plus parallel flows to
`2403:300:1366:9::{c,f,12}:443`, `2403:300:1369:0:6::1:443` (**Apple-China ranges**),
`2a02:26f7:d0/ce:...:443` (Akamai). h2 fallback uses Apple + CDN edges alike.

Why earlier hooks missed it: Network.framework embeds its **own private nghttp2**
(local statics `_ZL13send_callbackP15nghttp2_session...`,
`_ZL23nw_http2_submit_messageP17nw_protocol_http2P11nw_protocolP12http2_streamP8nw_frame`,
`_ZL39nw_http2_stream_make_and_submit_headersP17nw_protocol_http2P12http2_streamP11nw_protocolb`,
`on_frame_send_callback`, enumerated live in NSP's Network copy) — separate from
`libapple_nghttp2.dylib`, whose `nghttp2_submit_request` breakpoint never fired.
Hook with `-r` regex / exact mangled names: `/tmp/llcmds2.txt` + `/tmp/bphook2.py`.
Remaining question: which process owns the h2 tunnel (helper vs NSP vs neagent) —
flows show no owner in nettop/lsof; probe all three.

### Observations (user, live)
1. **CDN-direct fallback weakens the two-hop promise**: when the Apple ingress is
   blocked, the client connects **directly to the CDN relay** (Fastly edge) with a
   single `PrivacyToken`/`PrivateToken` — no Apple ingress hop. The CDN then sees
   client IP + destinations, contradicting the "two relays" marketing. Also confirms
   either scheme is accepted by Fastly edges (we got 200 with PrivateToken PAT; live
   client used PrivacyToken CF-family tokens on the same endpoint).
2. **Apple China ingress edges tried**: `2403:300:1366::x` (2403:300::/32, Apple China)
   appear as connect candidates alongside 17.248/2a02:26f7 edges — "one for privacy,
   one for convenience": Apple-operated edges exist inside CN networks; potentially
   usable from CN without crossing the border (convenience), though likely a separate
   policy realm (cn-cst config variants, `a.tthr.apple.com` EdgeHog_Weather_China).
3. Post-reboot + saddr-block removal: tunnel alive, ipleak shows **Cloudflare egress**
   (CF path = current active: `apple-relay.cloudflare.com`-family, PrivacyToken).

### Client implication
A minimal client can implement ONLY the Fastly/CF single-hop path (one CONNECT, one
token header) — the two-hop Apple-ingress route is optional. Document the privacy
difference: single-hop = CDN sees client IP; two-hop = only Apple sees it.

## 10. h2 fallback fully decoded; own client end-to-end

### Why earlier hooks missed the h2 path
Network.framework embeds its OWN private nghttp2 (local statics: send_callback,
on_frame_send_callback, nw_http2_submit_message, nw_http2_stream_make_and_submit_headers)
— separate from libapple_nghttp2.dylib. Hook BOTH (regex `-r` catches both copies).

### Hook recipe that works (lldb, works where frida can't attach)
- `nghttp2_nv_array_copy(out=x0, nva=x1, nvlen=x2, mem=x3)` ← THE money breakpoint:
  fires for every h2 header submission with plain nghttp2_nv[] (name,val,len,len)
- `nghttp2_submit_request(x0 sess, x1 pri, x2 nva, x3 nvlen)`, `nghttp2_submit_headers`
  (x3 nva, x4 nvlen), `nghttp2_hd_deflate*` (x3 nva, x4 nvlen) — 14 locs (both copies)
- Backtraces reveal: nw_masque_send_connect → nw_http2_submit_message;
  nw_http_request_access_extended_connect_protocol; data via
  nw_protocol_masque_finalize_output_frames (thousands of hits = tunnel data plane)

### h2 fallback topology (captured verbatim, 03:4x session)
TCP h2 (TLS w/ ALPN h2) to relay edge. TWO CONNECT styles multiplexed:
1. CHAINING CONNECT (build multi-hop): :method CONNECT, :authority <next-relay>:port
   (q1.us-pst.gh-g.v1.akaquill.net:443 | us-pst.exp.fastly-masque.net:2495 |
   cp4.cloudflare.com:443), listener-association: <fresh UUID per CONNECT>,
   priority: i, proxy-authorization: PrivateToken token=<Apple PAT, lead 00 02>
2. ORIGIN CONNECT (data): :method CONNECT, :authority <origin>:443, priority: i,
   proxy-authorization: PrivacyToken token=<CF RSABSSA 321B, lead 01 7b> (cp4/CF
   sessions) or PrivateToken PAT (Fastly/Akamai), sec-ch-geohash: "wx4f" (quoted).
   After first stream on an h2 session, later streams OMIT the token (only
   method/authority/priority/geohash remain).
- NO geohash on chaining CONNECTs; NO listener-association on origin CONNECTs.
- All fallback CONNECT tokens captured this session were Apple PATs (00 02) on
  chain links; origin streams carried CF PrivacyToken. Vendor↔scheme pairing:
  Fastly+Akamai edges accept PrivateToken PAT; CF edges use PrivacyToken RSABSSA.
- Fallback rides TCP/443 (Akamai 172.224.0.0/16, Apple-China 2403:300:1366/1369)
  and TCP/2495 (Fastly). NO Apple ingress in fallback — direct to vendor egress
  (user's "CDN-direct" observation; weakens two-hop privacy, by design fallback).
- h3 path (normal) still exists in parallel; h2 fallback engages when h3 blocked.

### 🏆 OWN CLIENT END-TO-END (tools/probes/h2tunnel_full.py)
CONNECT example.com:443 → us-pst.exp.fastly-masque.net:2495 (TCP, plain TLS+ALPN h2,
openssl s_client transport) with {priority: i, proxy-authorization: PrivateToken
token=<Fastly PAT b64url>}: 200 + proxy-status next-hop=Cloudflare IP. Then REAL TLS1.3
handshake driven through the h2 DATA frames via ssl.MemoryBIO — ServerHello+cert
received, chain VERIFIED (CERT_REQUIRED), application data round-tripped. The earlier
"200-then-close" was a malformed hand-built ClientHello (origin alert 0x32), NOT a
proxy limitation.
- Minimal working client recipe (single-hop Fastly): TCP → TLS(SNI us-pst…) ALPN=h2 →
  H2 CONNECT origin {priority, PrivateToken PAT} → 200 → raw bytes both ways.
- CF token pairing: keychain CloudFlare store token (01 7b keyID 7bda8433…) got 401
  at us-pst:2495 (wrong vendor pairing); same-keyID fresh mints live in helper memory
  (RSABSSA blinding re-randomized per mint). Extract live tokens via nv_array_copy
  hook or re-read keychain close to mint time.
- corrected earlier note: h2 fallback EXISTS (622MB TCP flow proof, Apple-China edges).

### Files
- tools/probes/h2tunnel_full.py — end-to-end TLS-over-relay proof
- tools/probes/bphook2.py + llcmds2.txt — nv_array_copy/submit hooks (pid-tagged)
- tools/probes/nsph2.js/.py — frida NSP symbol-surface hooks
- research/h2dump_sanitized.log — 49k lines of captures (cookies stripped)

### Next
- Optional: two-hop replication (chain CONNECT to q1/relay:2495, then inner CONNECT)
- Build the real client: Go (quic-go lacks RPK → use TCP h2 first; Rust boring2 for
  h3 RPK later). SOCKS5 front → per-origin CONNECT on pooled h2 session(s).
- Full JWT recapture still pending (self-minting path).


---

# Part III — Mint chain, token capture, policyblock

## 11. Login chain: GrandSlam/anisette boundary

### What NSP logs revealed
- `authentication type BAA_ANISETTE` — fetchAuthTokens auth = anisette-based BAA,
  NOT Secure-Enclave-only. Cross-platform mint plausible (apple-private-apis crate
  implements GrandSlam+anisette in Rust).
- Token fetch runs via **OHTTP oblivious path**: `gateway-ts.apple.com` +
  `tokens.lci.callstream.ai` oblivious hops ("oblivious path is ready" right at mint).
  Inner fetchAuthTokens POST is sealed before leaving NSP → network capture useless;
  must read pre-seal plaintext from NSP memory (frida Memory.scanSync for
  'fetchAuthTokens'/'X-Mask-Subscription-Token' context dumps — /tmp/memscan.js).
- Mint trigger = "Token low water mark hit for <vendor> agent" → "adding N tokens".
  Fires after WiFi cycle; NOT after iPR Settings toggle (Settings toggle is a no-op).
- After our keychain purge, tokens stay **memory-only** — keychain items no longer
  recreated (CSSMERR_DL_DATASTORE_DOESNOT_EXIST storm at NSP boot). Harvest-via-
  keychain now requires reboot or fresh relay state.
- No CFNetwork/NSURLSession body hook caught the token request (setHTTPBody fires
  only for unrelated requests). URL-filtered ObjC-evaluator hooks armed for next try.

### Cross-platform login roadmap (user requirement: login on every OS)
1. GrandSlam SRP-6a + 2FA + anisette provisioning — prior art: Dadoum
   apple-private-apis (Rust), pyprovision. No hardware dependency.
2. Mint subscription JWT (ES384) via p*-acsegateway — needs full request capture
   (still pending; inner request via memory scan).
3. fetchAuthTokens: RSABSSA blinding w/ config f7 keys + anisette/BAA headers.
4. Tunnel: h2-TCP single-hop PROVEN (§10); h3+RPK later.

### fetchAuthTokens request captured in full (tools: /tmp/akid.js via NSURLSession hook)

Request (NSURLSession in NSP, HTTP/3 to mask-api.icloud.com → 17.248.216.28, 200 in 458ms):
```
POST https://mask-api.icloud.com/prod/v1/fetchAuthTokens
X-Mask-Subscription-Token: <JWT ES384>      (captured locally; real value not published)
X-Mask-User-Tier: SUBSCRIBER
Retry-Attempt: 0
X-Mask-Client-Info: <MacModel> <macOS;XX.Y;ZZZZZ>
Content-Type: (protobuf, 10594 bytes)
```
JWT payload: {"accountId":"<dsID>","iss":"apple.cloud.subscriptions.p180","limit":1,
"featureKey":"networking.privacy.subscriber","deviceId":"<UDID>","iat":…,"exp":iat+86400,
"jti":uuid,"drBuddyPartition":179}; header {"vid":2,"alg":"ES384","kid":…}.
⇒ JWT = 24h, device-bound (UDID), minted by AuthKit on request:
`-[AKAppleIDAuthenticationController fetchTokensWithAltDSID:tokenIdentifiers:completion:]`
(akd → GSA). This is the cross-platform login boundary (GrandSlam+anisette territory).

Body protobuf (research/fetchAuthTokens_body.bin):
```
f1 = 1                              authType (BAA_ANISETTE)
f2 = attestation (2132 B)
   f1 = 71 B  ECDSA-P256 DER sig    (device BAA leaf key, Secure-Enclave-backed)
   f2 = 1502 B cert chain DER       "Basic Attestation User Sub CA11" leaf, OU "BAA
                                     Certification", CN=<64hex>, 30-day validity
                                     (30-day window), serial = <redacted>
   f3 = 551 B  root DER             "Basic Attestation User Root CA11" (valid → 2032)
f3 = token request (8454 B)
   f1 = "https://mask.icloud.com:443"   origin
   f2 = 32 B  nonce/salt
   f4 = "Apple"                         issuer name
   f5 × 32 = 259 B blinded messages     (RSABSSA, 2048-bit + 3 B framing) — batch of 32
```
Response: HTTP 200; parsed by `-[NSPPrivacyProxyTokenActivationResponse readFrom:]`
(protobuf: tokenExpiryTimestamp, tokens[]). Tokens stored memory-only after keychain purge.

### Cross-platform login = three device-bound artifacts
1. Subscription JWT (24h, UDID-bound) ← akd/GSA "token identifier" mint (hooked next)
2. BAA attestation chain (SE-backed key, 30-day leaf) + per-request ECDSA sig
3. Blinded messages (pure crypto — RSABSSA blind w/ config f7 keys) — portable
Items 1–2 need an Apple device with Secure Enclave → architecture options:
   (a) Mac companion "credential signer" (harvest JWT + BAA sig on demand via XPC/API),
       other-OS clients consume tokens; (b) test whether server accepts anisette-only
       (authType variants: `+[NSPPrivacyProxyTokenAttester StringAsAuthType:]`);
       (c) replay captured attestation within 30-day leaf validity if sig is static.

### fetchAuthTokens variant tests (tools/probes/fat_variants.py, JWT valid 24h)
| Variant | Result | Meaning |
|---|---|---|
| A: byte-exact replay | **200**, 32×256B RSA sigs | attestation not single-use; replay OK |
| F: replay + new nonce | 400 | nonce format/challenge checked (or sig covers it) |
| G: replay + 30 (not 32) blinded msgs | 401 | **attestation sig is bound to request content** |
| B: authType=1, no attestation | 401 | BAA mandatory for type 1 |
| D: authType=2, no attestation | 401 (not 400) | **authType=2 is VALID**, needs other creds |
| C/E: authType=0/3 | 400 | not valid types |
⇒ Fresh tokens for authType 1 need a fresh Secure-Enclave signature each mint.
   authType 2 (anisette-only?) is the candidate portable path — untested (needs
   anisette material in the request; map enum via +[NSPPrivacyProxyTokenAttester StringAsAuthType:]).

### JWT origin
NSP → Accounts DB sync → **AMS service token**: `-[AMSServiceTokenTask
initWithAccount:serviceIdentifier:useCachedServiceToken:]` (AppleMediaServices, in-process).
JWT cached ~24h; NSP restart forces re-request. akd logs show "Attestation map does not
contain the cert attestation. Skipping device token fetch" (BAA device token path, benign).

### Auth strategy matrix (from NSP binary strings + runtime; tools/hooks/)
Classes (main binary /usr/libexec/networkserviceproxy): NSPAnonymousToken ("AnonToken"),
NSPAnisette ("ANISETTE"), NSPBAA ("BAA"), NSPBAA_Anisette ("BAA_Anisette"). Enum strings:
"ANISETTE", "BAA_ANISETTE", "TOKEN". Live config → BAA_Anisette strategy (confirmed by hook).
TokenActivationQuery protobuf (from writeTo: disassembly):
  f1 int32 authType · f2 submsg baaParameters · f3 submsg tokenInfo · f4 bytes authInfo ·
  f5 repeated submsg auxiliaryAuthArrays{f1 int32 authType, f2 string label, f3 repeated bytes}
NSPAnisette.sendRequestForTokens:…tokenActivationQuery:… just serializes the query as body;
anisette material presumably in f4 authInfo and/or session-level headers (unresolved).
Live anisette from NSP AuthKit: `[[AKAnisetteProvisioningController alloc] init]
anisetteDataWithError:]` → {MID, OTP, RD} (tools/hooks/anidata2.js). Blind attempt
(authType=0 + anisette as HTTP headers) → 400: body format for ANISETTE type still unknown.
Token cache: NSP keeps a persistent store outside login.keychain (survives restarts; tokens
"added" with no network fetch) — likely data-protection keychain. Fresh NSP + fresh Safari
helper sometimes triggers real fetches ("Sending request for…" log) — the capture window.

### Bottom line for "login on any OS"
- Apple ID sign-in (SRP-6a + 2FA) + anisette: portable (prior art).
- Subscription JWT = AMS service token (AMSServiceTokenTask, serviceIdentifier TBD): portable
  in principle; capture pending (NSP caches ~24h).
- Token issuance under BAA_ANISETTE: requires Secure-Enclave signature bound to the request
  → not portable. Portable iff ANISETTE(0) or TOKEN(2) type is accepted by the issuer —
  type 2 is recognised (401 vs 400), format unknown. Next: resolve f4/aux fields via
  selector-level disassembly of NSPAnisette/NSPAnonymousToken, or force a network mint on a
  fresh NSP with the redirect hook (tools/hooks/redirect.js) armed from spawn.

### 🏆 VERDICT: token mint requires Apple hardware attestation in BOTH modes (09:4x)
Forced NSP to its non-BAA strategy (redirect hook, tools/hooks/combined2.js): it sent
authType=2 (TOKEN) with NO attestation in body, NO anisette headers — only
X-Mask-Subscription-Token (JWT), X-Mme-Device-Id, X-MMe-Client-Info, X-Mask-User-Tier,
X-Mask-Client-Info, Retry-Attempt, `Content-Type: application/private-token-request`
→ HTTP 200. Replaying/mirroring that request from curl (fresh RSABSSA-blinded msgs,
tools/mint_tokens.py, exact headers) → **401**. Reason found in NSP TLS log:
`TLS 1.3 client read_certificate_request → send_client_certificate` — the token-fetch
session is **mutual TLS** with a device client certificate:
  DP keychain (kSecUseDataProtectionKeychain, access group com.apple.networkserviceproxy):
    key  `PrivacyProxy-rk-ucrt`      (private key, Secure-Enclave-bound, non-exportable)
    genp `PrivacyProxy-combined-ucrt` (cert chain, 2053 B DER; research/baa_client_cert.der)
  leaf: CN=<sha256>, OU=BAA Certification, O=Apple Inc.; issuer "Basic Attestation User
  Sub CA1"; 30-day validity; serial=<redacted>. Issued via akd ("Fetching BAA certs…",
  attester.gateway.icloud.com/token-request). Token pool also lives in this DP store
  ("PrivacyProxy-combined-ucrt" data = NSKeyedArchiver tokenArray bplist).
So: BAA_ANISETTE = attestation in body (works w/o mTLS); TOKEN = attestation via mTLS.
Either way the Secure Enclave must sign per-request → **no self-mint on non-Apple hardware**.
Replay protection: TOKEN-type blinded msgs are single-use (exact replay → 401); BAA-type
tolerated byte-exact replay (variant A → 200).
Token REDEMPTION is not device-bound: Mac-minted tokens redeemed fine from plain openssl
TLS (no client cert) ⇒ tokens are portable bearer credentials → companion architecture.

### External validation: Kiesel & Classen, "Privacy Promises Unmasked" (MobiHoc '25, open access)
research/mobihoc25_privacy_promises_unmasked.pdf (+ mobihoc25.txt). Same-research-space
independent confirmation of our results: token extraction/injection from Keychain,
tokens reusable within HTTP session + invalidated on close (contradicts Apple's
single-use claim), geolocation spoofing w/o plausibility checks, config-fetch identity
leak (JWT carries DSID+UDID), MASQUE-over-QUIC with TCP fallback, custom Linux client
(400 LoC Python, h2, nested CONNECT chains, arbitrary vendor combination).
Their artifacts: github.com/mowisec/privacy-proxy (README-only; vendor-requested delay).
⇒ our client follows the same accepted architecture; cite in README.

### Token persistence discovery (11:0x)
NSP's data-protection keychain (agrp com.apple.networkserviceproxy, pdmn=dku) holds only
4 items now: server-timestamp / combined-ucrt (BAA cert chain) / rtc-reset-count /
monotonic-clock — NO token stores. After our earlier purge, mints go to the in-memory
pool only; the ProxyToken stores (file keychain) were deleted and not recreated.
⇒ Companion export must run while tokens exist in EITHER keychain; if both are empty,
trigger a mint cycle (WiFi toggle) and re-export; tokens then re-appear in the DP
keychain ONLY after NSP restarts with a populated pool (untested) or on reboot.
Note svce is com.apple.mobileactivationd for all DP items (key on kSecAttrLabel+agrp).

### authType 5/6 final verdict (15:4x session, post-PrivateRelayFix)
Fresh successful mints captured at setHTTPBody: ALL live requests are authType=1
(BAA_ANISETTE): f1=1, f2={f1=ECDSA sig (70-71B), f2=leaf cert 1502B "Basic Attestation
User Sub CA11", f3=root 551B}, f3=origin/nonce/blinded/issuer. NO f4 authInfo, NO f5
aux arrays in any real request. ⇒ anisette material travels ONLY as... nothing in body;
the "anisette" in BAA_ANISETTE refers to the AuthKit session context, not extra fields.
Our probe matrix now complete:
  authType=2 (NSPAnisette strategy): 401 (issuer rejects anisette-only for this tier)
  authType=4 (NSPAnonymousToken):   500 (unsupported)
  authType=1 w/o f2 attestation:    401
  authType=1 w/ fresh blinded msgs: N/A (f2 sig binds to body content — proven by G-test)
⇒ FINAL: token issuance REQUIRES the Secure-Enclave BAA signature (authType=1) or mTLS
client cert (TOKEN path). Pure-Go login+mint is cryptographically impossible without
Apple hardware. Any client can ship bearer-token mode (companion export) — same
architecture as Kiesel/Classen MobiHoc'25. the mint chain uses RSABSSA+PSS (Python: tools/mint_tokens.py;
token verification and future vendor-agnostic blinding tests).

### RSABSSA + PSS validated
- validated against RFC 9474 test vectors: Blind/Finalize (Prepare(rand32||msg),
  PSS + PSSZERO, SHA-384); `pss.go`: dependency-free PSS verify + SPKI parse.
- Tests: RFC 9474 A.2 vector (4096-bit, PSSZERO) — encoded_msg reproduced
  byte-exact, Finalize(sig) matches RFC sig; round-trip Blind→issuer(z^d)→
  Finalize cross-verified with stdlib rsa.VerifyPSS for salt 48 and 0.
- Gotcha fixed: emBits = modBits-1 (RFC 8017), NOT modBits (top bit must be
  cleared); emsaPSSEncode takes pre-hashed mHash.

## 12. Token capture from live NSP; client end-to-end

### Capture method (durable: tools/hooks/token_xpc.js + token_xpc.py)
Hook `xpc_data_create` inside networkserviceproxy, filter len 321/354 → the
FINAL token blobs as NSP builds proxy-authorization headers. Drive fresh
sessions (WiFi bounce + Safari) to populate. ~1 min capture yields 25-35
unique tokens (Apple PAT 354B, Akamai 321B, CloudFlare 321B, Fastly 321B).

### Blinding myth corrected
The NSP vendor-token flow does NOT blind: request f3 = 60×256B = PSS-encoded
messages (EM = EMSA-PSS-ENCODE(SHA384(msg32), modBits-1, salt48)); the issuer
returns sig = EM^d directly. Verified: for captured blobs,
sig^e mod n == valid PSS-EM (trailer 0xbc, 48B salt) under the vendor's
config token key. saltsArray in the store archive = $null (no r stored).

### keyIDs cryptographically attributed (vs 15:0x config keys)
  d0903328… = Akamai;  7bda8433… = CloudFlare;  f2ce7cca… = Fastly
(earlier "keyID ≠ hash(SPKI)" stands — keyID appears to be a rotated-modulus
prefix, e.g. Akamai n_prefix d0910004… → d0903328….)

### Redemption header matrix (empirical)
  Fastly edge (us-pst.exp.fastly-masque.net:2495) + Fastly RSABSSA token +
  header `proxy-authorization: PrivacyToken token=<b64url>` +
  `sec-ch-geohash: "wx4f"` → CONNECT 200. (Earlier probe-era note claiming
  PrivateToken/PAT on vendor egress is wrong for vendor tokens: Apple PAT
  (0002…) → 401 on Fastly egress; PATs are for the Apple ingress chaining hop.)

### Token portability (confirms Kiesel/Classen)
Captured tokens had ALREADY been spent by NSP's own (closed) h3 sessions and
still validated in a fresh h2 session from a client on another host —
tokens are bearer credentials, portable across sessions/processes/OSes.

### relayd fixes landed
  - h2 stream id must be odd starting at 1 (sid=2 → GOAWAY "invalid stream id")
  - full SETTINGS (CONNECT protocol, MAX_CONCURRENT, INITIAL_WINDOW_SIZE 1 MiB,
    MAX_FRAME_SIZE) + conn WINDOW_UPDATE — minimal SETTINGS got EOF on gh-g edges
  - RPK TLS: InsecureSkipVerify + VerifyPeerCertificate TOFU (config pin_tls
    pins are 91B EC SPKIs for the ingress; gh-g egress presents 740/1298B RSA
    RPKs that rotate independently)
  - scheme chosen by blob lead: 0x0002 PAT → PrivateToken, 0x01 → PrivacyToken
  - bundle v1 in use: stores[].tokens[] = {blobs:[b64url], exp_apple_epoch}
    (bundle.json built from xpc captures: Apple 16, Akamai 13, CF 5, Fastly 3)

### Open
  - Akamai gh-g edge (q1…akaquill.net:443): EOF after SETTINGS — needs
    different handshake (h3-only? HTTP/1.1?) — Fastly 2495 works, not blocking
  - CloudFlare cp4:443 TLS EOF — same class of issue

## 13. Policyblock: takeover-free minting + capture

### Goal
Goal: iPR usable ONLY by the relayd client — no DNS/Safari/HTTP takeover.
Since "service Active" == "kernel divert policies installed" in stock NSP, the
policyblock dylib splits them.

### tools/policyblock/policyblock.dylib (loaded via launchctl setenv DYLD_INSERT_LIBRARIES)
- BLOCKS 4 user-facing installers of NSPPrivacyProxyPolicyHandler
  (addObliviousProxyAgent / addProxiedContentAgent / addPreferredProxy /
  addNetworkDiscoveryProxyAgent) → service Active + minting, but the kernel
  flow-divert never installs → zero takeover, even with the Settings toggle ON.
- INTERCEPTS the config fetch (fetchConfigFile via
  -[NSURLSession dataTaskWithRequest/URL:completionHandler:] on
  __NSCFURLSession/__NSURLSessionLocal/NSURLSession) and serves
  tools/policyblock/good_config.bin (raw protobuf from good.plist's
  ProxyConfigurationData; 19 tier-2 policies) — kills the region-regression loop
  (the local splitter fake-IP intercepts mask-api and serves the broken CN config).
- CAPTURES each mint cycle to tokens/mint_events.log:
    REQ <hex>  request body (keyID f2 + EMs f3)
    RNG <hex>  32-byte SecRandomCopyBytes outputs (msg candidates)
    SIG <hex>  activation sigs (index-paired with EMs)

### Bugs fixed on the way (for the next session)
1. dylib arch must be arm64e (fat -arch arm64 -arch arm64e); arm64 → dyld abort.
2. Interposed wrappers replacing methods that RETURN objects must return the
   original's result — void wrapper on dataTaskWithRequest: → garbage x0 →
   doesNotRecognizeSelector crash.
3. Per-selector originals for the two dataTask variants (request vs URL); one
   shared "last saved" original passed an NSURL to the request-variant →
   CFURLCopyAbsoluteURL crash.
4. **SecRandomCopyBytes interpose had the wrong param order** — real sig is
   (rnd, count, bytes); mapping it as (buf, len, flags) made EVERY SecRandom
   call return -1 without writing randomness → NSP's clientNonce came out null →
   "Token fetch failed ... null clientNonce" + per-agent "Subscriber Unsupported".
   Fixed: fill via getentropy(2) directly (same CSPRNG; no dlsym recursion —
   dlsym on the original resolves back to the interposed wrapper).
5. launchd exponential throttle: every crash-loop/restart extends the deferral
   (600→1200 s). Do NOT poke kickstart; wait out the deferred spawn.

### State summary
- Fixed dylib built; NSP respawn (throttled) expected shortly after.
- Pending verification: RSABSSA fetches succeed (Apple/Fastly/CF) with
  clientNonce non-null → mint_events.log REQ/RNG/SIG populated →
  `tools/build_mint_bundle.py tokens/mint_events.log` → bundle → relayd test.
- Bundle v1 on disk was valid for days regardless; policyblock block verified
  (curl stays CN direct with the service Active).
- regionguard: re-bootstrapped (config backstop). DYLD_INSERT setenv is
  session-scoped (cleared at logout/reboot — re-run:
  launchctl setenv DYLD_INSERT_LIBRARIES <path>).


---

# Part IV — The Rust data plane: build-out and matrix


## 14. Native client hello; rotating SNI

Capture: native client session right after NSP respawn (toggle On), en0,
`/tmp/native.pcap`. The active native data path is **TCP/443 h2 fallback to the
Apple ingress** (`17.248.195.29`), NOT QUIC, NOT the Fastly edge:

- ALPN: `h2`, `http/1.1`
- ClientHello = BoringSSL family: GREASE cipher first (0x8a8a), full 20-suite
  list (incl. 3DES), GREASE keyshare entry, 6 groups (GREASE, X25519MLKEM768,
  x25519, secp256r1, secp384r1, secp521r1), key shares X25519MLKEM768 + x25519
- **SNI is a rotating, obfuscated per-session name: `-vm.w24ho41a5jjrp4.sru`**
  (22 chars) — NOT `mask-h2.icloud.com` / `mask.icloud.com`. Neither name
  appears in good_config.bin; the name must come from a dynamic channel
  (likely the OHTTP-encrypted fetchPreferredPath/config response).
- This likely explains the historic `mask-h2` EOFs: static SNIs are rejected
  by the ingress edge family.

TLS-stack gate (us-pst.exp.fastly-masque.net:2495, controlled experiments):

| Transport | Flight bytes | Result |
|---|---|---|
| Go crypto/tls | Go HPACK | 200 OK (repeatable, any content) |
| Go crypto/tls | rustls HPACK block (injected) | 200 OK |
| Go crypto/tls, reordered ciphers / TLS1.3-only | Go HPACK | 200 OK |
| rustls ring + fresh rustls HPACK | byte-identical Go flight | TARPIT (stream accepted, window granted, response blackholed, close ~10s) |
| rustls aws-lc-rs (+TLS12, +MLKEM keyshare) | byte-identical Go flight | TARPIT |
| OpenSSL 4.1 s_client, BoringSSL (boring), Apple native TLS | byte-identical Go flight | TARPIT |

⇒ the edge gates on the TLS ClientHello (fingerprint), passing at least
Go's crypto/tls and Apple's own stack; content, token, timing, record
boundaries and hello size are all ruled out (controlled byte-identical
replays). Mimicry requires emitting Go's exact hello — rustls cannot
(custom extensions unsupported); boring/openssl custom-ext callbacks can
try, but extension ORDER is fixed per stack.

Native hello capture + PCAP: `/tmp/native.pcap`, `/tmp/native2.pcap`;
dissection commands in this section. ClientHello (native) also decoded:
ciphers GREASE-first; SNI see above; `session_id` 32B random.

## 15. Rust data plane working (the 3-byte stream-id bug)

**The "TLS fingerprint gate" was our own bug.** The vendored-framing Writer
slice `sid.to_be_bytes()[1..4]` emitted a **3-byte stream id** — every h2
frame we sent was one byte short, so every edge parsed our frames shifted
(read_frame had the mirror bug). After the fix:

| Entry (Rust, no Go involved) | Result |
|---|---|
| Fastly `us-pst.exp.fastly-masque.net:2495` | **CONNECT 200 + real origin content, repeatable** (example.com:80 HTML; :443 inner TLS + GET via google.com) |
| Cloudflare `cp4` (RPK, wired per-vendor) | **CONNECT 200 + real content, repeatable** |
| Akamai `q1.us-pst.gh-g.v1.akaquill.net:443` | **CONNECT 200 + real content (1 of 3 attempts)** — edge state flaky; the archived Go client EOFed 2/2 at the same time, so not a rustls issue |
| Apple ingress (mask.icloud.com/mask-h2) | TLS/RPK completes; h2 needs the **rotating per-session SNI** (§14) — source not yet extracted (not in unified-log dumps; OHTTP-wrapped or computed) |

Also: hello mimicry is gated behind `RUSTLS_GO_HELLO` (set only for edge
dials) so inner TLS to real origins uses the vanilla rustls hello;
`TUNNEL_DUMP` hex-logs the tunnel byte streams; `FLIGHT_DUMP` dumps the
plaintext h2 flight from the vendored rustls Writer.

## 16. SOCKS5 greeting bug (diagnosis method)

**The `relayd socks` "hang" was a protocol bug, not a runtime/tokio issue.**
`handle_client` read the VER byte then sized the methods buffer as
`vec![0u8; n[0]]` — using VER (0x05) as the method COUNT instead of reading
the next byte (NMETHODS). Every RFC-1928 client sends `05 01 00` (one
method), so the server waited for 5 method bytes that never arrived: the
greeting reply was never sent, and clients (curl/nc/python) timed out.
Diagnosed by bisecting a minimal accept/echo example against the verbatim
`handle_client` clone inside the same crate (all deps + vendored rustls
ruled out — the delta was the greeting parse only). Fixed: read NMETHODS
byte, then `vec![0u8; nm[0]]`. Verified: greeting reply `05 00`, curl
`--socks5-hostname` through the tunnel → HTTP 200 on example.com and
google.com (Fastly entry, real content, ~1.4-1.9 s).

## 17. Rotating SNI emitted from boringssl

**SNI override from boring works.** The boring SNI *callback* never runs on
the client side (BoringSSL invokes `servername_callback` only in the SERVER
handshake path; client hello SNI comes solely from the preset hostname via
`SSL_set_tlsext_host_name` at `into_ssl` time — no per-SSL hook runs
afterwards). Working routes:

1. tokio-boring: `SslConnector::configure()` then `tokio_boring::connect(cx,
   <rotating-name>, tcp)` — the **domain string** is the SNI source, so just
   pass the rotating name as the connect domain and dial the edge IP/hosts
   separately. Wire-verified: ClientHello carries `-vm.w24ho41a5jjrp4.sru`
   with `us-pst` SNI removed. Also `cx.set_use_server_name_indication(false)`
   + `ssl.set_hostname()` does NOT work post-`configure()` (into_ssl runs
   later and overwrites).
2. A boring-sys patch (extensions.cc `ssl_check_clienthello_tlsext`
   preflight) was built but is **unnecessary** — route 1 suffices; drop it.

Hello parity with Apple's own h2-fallback hello: disabling GREASE
(`set_grease_enabled(false)`) makes the boring ClientHello match Apple's
extension set exactly — `[0,23,65281,10,11,35,16,13,51,45,43]` in the same
order (boring sends MLKEM1024 first in key_share like Apple; 45/43 are
also present; sizes 1493 vs Apple's 1493).

**Remaining blocker for the native ingress entry is NOT the hello anymore:**
the ingress returns SETTINGS(+ACK) then blackholes the request — identical
behavior for the default SNI and both rotating names tried, while the Go
client still completes 200s through Fastly at the same moment with the same
bundle. So token/session state on that entry (which token store Apple maps
to the native ingress, and what per-session state the SETTINGS/ACK exchange
requires) is the open variable, not TLS.

## 18. Two-hop tunnel: Apple ingress via h3/QUIC

**The Apple ingress is h3/QUIC-only, and RPK-requesting is mandatory.** The
400/401 blackholes came from the WRONG transport: the TCP/443 gateway at
17.248.195.29 answers CONNECT with `AppleHttpServer` 400s (it is not the
relay ingress), while `mask.icloud.com:443` is h3-only (the earlier Go prototype's
quic handshake CRYPTO_ERROR 0x128 also gets past it but was the wrong
layer). Proven path (examples/quinn_h3.rs):

1. **QUIC to `mask.icloud.com:443`** with the vendored rustls **RPK verifier**
   (`rpk_config` + `OfferRpk`, ALPN h3) via **quinn + quinn-proto on our
   vendored rustls fork**. NOTE: system resolver fake-IPs mask.icloud.com →
   6.0.0.66 (phantomsocks); dial the real IP directly (17.248.163.74 etc.).
2. **h3 crate (0.0.8) + h3-quinn** for the request stream — hand-rolled h2
   framing/QPACK fails with H3_SETTINGS_ERROR (0x109)/H3 frame errors; the
   crate emits correct control/SETTINGS/QPACK streams.
3. Request: `CONNECT` with **exactly ONE proxy-authorization header (the
   Apple PAT, PrivateToken)** to `https://<egress-edge>` → **STATUS 200**
   with `proxy-status: PrivacyProxy; next-hop="<egress IP>:2495"`. Both
   auth headers together → **401 proxy_internal_response**; zero → 401.
   The Go prototype's two-auth-header-on-CONNECT design was wrong for this
   ingress — the EXIT vendor token belongs on the chained egress hop.
4. Sending an origin's inner TLS ClientHello on the bidirectional tunnel →
   **TLS ServerHello flight (1315 B) comes back through the relay**: Rust →
   Apple ingress → Fastly egress → origin, end-to-end.

Native h3 ClientHello (decrypted QUIC Initial from /tmp/native.pcap): ALPN
h3, groups ONLY 0x11ec (MLKEM768X25519), key_share 0x11ec+0x001d,
sig_algs ONLY ecdsa_secp256r1_sha256 (0002 0403), **ext 20
server_certificate_type = 0x02 (RPK)** — RFC 7250 rpk offer. Our rustls
RPK hello is accepted as-is (no fingerprint gate on this ingress so far).

## 19. Transport matrix (all cells exercised)

Both transports wired into the client: `--h3` on `test`/`socks` dials the
edge over QUIC (quinn + vendored-rustls RPK verifier, ALPN h3, **8-byte
Initial DCID** — several edges drop 20-byte CIDs; DCID length was the
reason quinn "timeouts" differed from aioquic's OK), CONNECT via the h3
crate, tunnel = the bidirectional stream body. `--h2` = the existing TCP
path. Apple entries chain: h3 CONNECT to the ingress with uri = exit edge
+ Apple PAT (+exit token as second `proxy-authorization` where useful).

| Cell (ingress→egress, entry transport) | Result |
|---|---|
| Fastly→Fastly, **h2** (TCP 2495) | ✅ 200 + real origin flight, repeatable |
| Fastly→Fastly, **h3** (UDP 2495) | ✖ edge closes the connection on any CONNECT (H3_GENERAL_PROTOCOL_ERROR) with any token — Fastly's h3 dataplane exists (QUIC handshake OK) but doesn't serve CONNECT to us |
| CloudFlare→CloudFlare, **h2** (TCP 443) | ✅ 200, repeatable |
| CloudFlare→CloudFlare, **h3** (UDP 443) | ✅✅ 200 + `proxy-status: Cloudflare-Proxy; next-hop=…` + real origin flight, repeatable (probe AND `relayd --h3`) |
| Akamai→Akamai, **h2** | ~ flaky edge: sporadically answers (1/6, 1/3 windows) then refuses bursts (0/10); the archived Go client EOFed identically (read frame: EOF) |
| Akamai→Akamai, **h3** (UDP 443) | ✖ QUIC handshake OK (8-B DCID) but CONNECT always 400 (any token/authority variant tried) |
| Apple→Fastly, **h3** entry | ✅ 200 + next-hop fastly:2495 + real origin flight (h3 ingress → masque-h2 egress → origin TLS) |
| Apple→CF, **h3** entry | ⚠ CONNECT 200 + next-hop CF:443, but the raw pipe hits CF's TLS:443 (masque at CF is QUIC-only) → inner hello `eof`; structurally unsupported this way |
| Apple→Akamai, **h3** entry | ~ CONNECT 200 + next-hop; when Akamai's masque accepts the chained h2 CONNECT the origin answers (200+flight seen); currently edge-flaky, sometimes lands on Akamai's plain TLS:443 → alert 112 unrecognized_name |
| Apple ingress, **h2** entry | ✖ mask-h2/TCP gateway is a different service (AppleHttpServer 400s CONNECT, §18) |

Edges' QUIC listeners (QUIC handshake with 8-B DCID, verified): Fastly :2495
+ :443, CF cp4 :443, Akamai q1 :443 (multi-IP; staging IP set = wrong SNI →
handshake failure 112), Apple mask :443.

## 20. Ruling out client-side causes for the ✖ cells

**Apple→CF FIXED (6/6 repeatable).** Root cause: the chained TLS hop to the
egress edge used the Go-mimicry (non-RPK) hello; **CF's masque edges require
the RFC 7250 RPK offer** — handshake EOFed silently. `dial_chained` now
picks the hello per exit vendor: RPK config for CF (and the Akamai q1 IPs
keep the Go-mimicry hello), and Apple→CF is 200+flight every time.

**Fastly→Fastly h3 = edge limitation, not a client bug.** Systematically
ruled out: NO_RPK hello, ALPN variants (h3/masque/h3-masque/connect-udp),
SETTINGS variants (grease off, H3_DATAGRAM, ENABLE_CONNECT_PROTOCOL,
QPACK_MAX_TABLE_CAPACITY=4096 via a patched h3 crate), `:protocol` extended
CONNECT forms (connect-ip/udp/tcp), no-priority, unquoted geohash — every
variant gets `H3_GENERAL_PROTOCOL_ERROR` connection close exactly when the
CONNECT hits the request stream; control+SETTINGS alone survive. And the
**native client never sends UDP to Fastly** (/tmp/native.pcap: all UDP/443
goes to 17.248.x only) — Apple's h3 usage is ingress-only; its Fastly
dataplane is TCP/2495 h2. Fastly h3 on 2495 doesn't serve CONNECT.

**Akamai:** all stacks (Rust direct, Rust chained, Go, 5 pinned IPs, both
hello styles) have been refused in long windows (settings/rollout on the
edge); the same cells answered 200 in other windows. Akamai h3 CONNECT =
400 always. Passive evidence
only — CDN isolation (router firewall) is the planned next lever.

**Akamai follow-up:** still refused on every stack (Rust h2 direct,
Rust chained, Go; all resolved IPs pinned; h2 = silent TCP close after
SETTINGS/WINDOW_UPDATE ack, h3 = CONNECT 400). Other windows answered 200
with the SAME code and token keyID — pure edge-side state. Retry when the edge heals (the
The archived Go client was the canary: when `--entry Akamai` answers again, the Rust
cells will too, byte-for-byte the same flow). Passive evidence only; CDN
isolation on the router (nft) is the next lever.

**Akamai token-swat test:** running the gh-g h2 CONNECT with the
**Apple PAT** (bundle swap) gets a different failure signature — a 4-byte
HEADERS block `48 82 68 01` (their custom HPACK/QPACK-hybrid, not decodable
as standard HPACK against our empty dynamic table) followed by immediate
stream end; with the **Akamai PAT** the stream just closes with no HEADERS
at all. Both are rejections, and the Apple-PAT shape proves the gh-g reads
and parses our CONNECT — the edge is actively refusing tokens it doesn't
currently accept, not failing on transport. Same code + Akamai token
answered 200+flight in earlier windows. Waiting on the edge to heal (Go
canary) — or router-level CDN isolation to see native traffic for the
exact current header shape.

**Akamai h3 400 root shape:** the gh-g h3 request path rejects **any**
request — plain `GET` (no token) → 400 with zero headers, same as CONNECT —
while an identical GET on cp4 answers 403 (expected auth stage). A 400 with
an empty header block on a request that CF's h3 stack accepts byte-for-byte
is an edge-side h3 request-path gate/defect, not an encoding issue (control
+ SETTINGS alone idle fine; manual QPACK encoder/decoder streams added
nothing). Akamai h2's silent close and h3's 400 both appeared at the same
boundary — one edge state, two transports.

## 21. Router CDN-isolation experiment

A staging router firewall file exists (local copy in the session notes,
NOT in the repo) with four commented "modes" for forcing the native client
onto one relay edge at a time by dropping UDP/443+2495 to the others
(TCP/h2 paths stay open). Syntax-checked with `nft -c`; inert until a mode
is uncommented. When enabled, capture points: the `cdn_fwd` chain counters,
native flow destinations via nettop, and the helper's `lsqpack_enc_enc_str`
stream for the header shapes per forced entry.

| mode | effect | what we get |
|---|---|---|
| FORCE-H2 | drop UDP 443+2495 to ALL relay edges | reproduce the historical h2-fallback capture state |
| ISOLATE-AKAMAI | drop Apple+Fastly+CF UDP (keep Akamai) | native client forced onto Akamai only → does its h3 CONNECT still 400, and what h2 header shape does it use |
| ISOLATE-CLOUDFLARE | drop Apple+Fastly UDP (keep CF+Akamai) | CF vs Akamai comparison |
| ISOLATE-APPLE | drop Fastly+CF+Akamai UDP (keep Apple) | Apple-h3-only baseline |

## 22. Router isolation: the native edge ladder

**Caveat first:** the §22-as-first-written conclusion ("mask-only, no
fallback") was taken while the policy-block dylib was still armed on NSP —
that state neuters the relay config and produced a poisoned observation.
Re-observed with the dylib **disarmed** and iPR freshly re-toggled; the
four isolation modes were then re-run with drop counters on the router's
forward chain, watching NSP only (the host's third-party VPN services —
usque, the Firefox-VPN proxy-demo — excluded; their flows to
`2a04:4e41:8001::1:2499`, `23.246.184.x`, `162.159.197.2`,
`216.126.225.224` are NOT the native client).

**The native ladder (on-wire, policy-block off):**

1. `mask.icloud.com` h3 — v6 `2620:149:af1/af6::10:443` (v4 `17.248/16`);
   fake-IP `6.0.0.67` appears locally via the DNS interceptor
2. **Akamai relay v6** — `2a02:26f7:168:0/1::ace0:…:443`
3. **Cloudflare relay v6** — `2606:4700:10::6814:…:443`
4. **Akamai relay v4** — `172.224.208.71:443` (a /24 that also appears in
   the router's `apple_ingress4` set)

**Per-mode observations:**

| mode | observed |
|---|---|
| ISOLATE-AKAMAI (drop Apple+Fastly+CF) | mask h3 Initials dropped (296 v4 + 18 v6); ladder stops before Akamai legs because mask itself is blocked |
| ISOLATE-CLOUDFLARE (drop Apple+Fastly v4+v6) | mask h3 dropped (988 v6 drops climbing), **and the ladder continues: Akamai v6 (`2a02:26f7:168`) + CF v6 (`2606:4700:10`) dials seen leaving the Mac — both then dropped at the router** |
| FORCE-H2 (drop all relay UDP) | h3 retries keep hitting drops; no TCP fallback dial from a cold NSP state — the historical mask-h2 h2 capture came from a warm/cached session |
| ISOLATE-APPLE (drop Fastly+CF+Akamai) | `2620:149:af1::10:443` full QUIC handshake completes (Initial + 1-RTT protected) |

**Corrected conclusion:** the native client **does** dial the CDN relay
edges directly, as a fallback ladder after mask.icloud.com h3 fails —
Akamai relay v4/v6 and CF relay v6 are all dialed by NSP itself, not only
server-driven egress hops. (The earlier "Akamai/Fastly/CF are never dialed
by NSP" statements are retracted.) The Rust client's per-vendor entries
mirror this topology.

## 23. Matrix re-review + dual-stack dial fix

Re-ran all 12 cells. Two fixes landed:

**Fix 1 — dual-stack QUIC dial.** `dial_quic` bound a v4-only endpoint
(`0.0.0.0:0`); mask edges resolve v6 first, so the ladder's first remote
(`2620:149:a43:111::7`) bounced with quinn's "invalid remote address" and
**all three Apple-chained cells failed**. `dial_quic` now binds a socket
matching each remote's family (`0.0.0.0:0` / `[::]:0` per address).
Apple→Fastly and Apple→CF are back to 200 immediately.

**Current matrix:**

| cell | state |
|---|---|
| Fastly h2 / CF h2 / CF h3 / Apple→Fastly / Apple→CF | ✅ working |
| Fastly h3 | ✖ edge closes CONNECT (H3_GENERAL_PROTOCOL_ERROR) — client-side ruled out exhaustively (§20); no CONNECT service on Fastly h3 |
| Akamai h2 | ✖ edge accepts the h2 session (TLS + SETTINGS + WU ack) but drops the CONNECT — token-gated refusal state; swat test (Apple PAT on the Akamai edge) returns the same 4-byte opaque block `48 82 68 01`, confirming the edge parses CONNECTs |
| Akamai h3 | ✖ CONNECT → 400 with an empty header block — for ANY method (GET too, no token), while the identical GET on cp4 answers 403; control+SETTINGS alone idle fine → edge-side h3 request-path gate |
| Apple→Akamai | ✖ chained to the same refusing Akamai edge state |

All three ✖/⚠ are edge-side: our bytes are accepted at the transport layer
and refused at the relay layer. The archived Go client was the canary: it fails
identically, so any change must come from Akamai's side (token key roll /
edge state), not from our stack.

## 24. The real NSP request shape (captured verbatim)

Frida hooks (`nw_http3_stream_send_fields` + `lsqpack_enc_enc_str`) on NSP
with the privacy-block dylib attached (capture-only; the dylib's "blocked
takeover" state is why the wire never showed CDN flows — the takeover was
off. With the dylib removed, HTTP curl egress = Fastly v6 `2a04:4e41:…`,
proving the native relay takes over TCP:80 end-to-end).

**Hop 1 — ingress (h3 CONNECT-UDP to mask.icloud.com):**
```
:authority            mask.icloud.com
:path                 /.well-known/masque/udp/<egress-edge>/<port>/
:protocol             connect-udp
proxy-quic-forwarding
capsule-protocol
priority
proxy-authorization   PrivateToken token=<PrivacyPass device PAT>  (×2)
```
- egress edge name+port live in `:path` — observed
  `us-pst.exp.fastly-masque.net/2495` and `cp4.cloudflare.com/443` (the
  fetchPreferredPath winner changes between sessions)
- the token is the **PrivacyPass device PAT** (`AAKrYizK…`, PrivateAccess
  Tokens chain) — NOT the RSABSSA vendor tokens in our bundle
- `proxy-authorization` is sent **twice** with the same PAT

**Hop 2 — egress (plain request inside the tunnel):**
```
:authority            <origin>:<port>          (seen: hostname:80 AND
                                                resolved IP:80 forms)
priority
proxy-authorization   PrivacyToken token=<exit-vendor RSABSSA PAT>
sec-ch-geohash        "wx4f"
```
- CF egress observed with the CloudFlare-store token (keyID 7bda8433);
  Fastly egress with the Fastly-store token
- no CONNECT, no `:protocol` — an ordinary proxied request

**Implications for our client:**
1. The ingress hop should be CONNECT-UDP (RFC 9298) with the egress in
   `:path`, capsule protocol enabled, HTTP datagram flow-control; the
   origin request rides the same session as hop 2's plain request.
2. Our h2 CONNECTs to Fastly/CF happen to work because those endpoints
   double as masque servers, but the native shape is CONNECT-UDP + plain
   request — Akamai's gh-g h3 edge (CONNECT 400) is likely CONNECT-UDP-only,
   which would explain the 400 for our plain CONNECT.
3. A device PAT (PrivacyPass) is needed for hop 1 — we cannot mint that
   offline; it must come from the keychain/live PAT store.

**CONNECT-UDP implemented in our client** (`connect_udp: true` on Apple
entries, `h3::ext::Protocol::CONNECT_UDP` extension — the h3 crate rejects
`.header(":protocol")` as an invalid header name; the pseudo rides request
extensions). The mask ingress now *responds* to our CONNECT-UDP
(client-geohash/client-address headers) but returns **400**:
the native hop-1 credential is the **PrivacyPass device PAT**
(`AAKrYizK…` — PrivateAccessTokens chain), not the RSABSSA Apple token we
hold. Hop 1 cannot be authenticated without a live PAT from the PAT store.

The complete native protocol (§25) is now reproducible shape-for-shape
except that one credential.

**Hop-1 credential (the blocker):** the CONNECT-UDP token (`AAKrYizK…`,
PrivacyPass/PrivacyToken shape) is NOT in any durable keychain store — the
policyblock store dump shows only the 9 RSABSSA ProxyToken stores. The
device PAT comes from the live PrivacyAccessTokens issuance chain
(PrivateAccessTokens daemon ↔ mask-api, BAA/anisette-authenticated, the
same chain §8 documented) and is short-lived — it cannot be minted offline.
That is the one missing credential for a fully native-shaped client; the
working cells (Fastly h2, CF h2/h3, Apple→Fastly, Apple→CF) keep working
because their masque endpoints accept our RSABSSA tokens directly.

**Capture-window status:** the relay session opens irregularly (config/
token-state driven, not on every bounce). When it does, the enhanced
`dumpSF` hook now also dumps x1/x2 (QPACK-encoded field block) alongside
the enc_str names, so the exact VALUES (`proxy-quic-forwarding`,
`capsule-protocol`, `priority` forms) can be decoded offline on the next
live window. Until then the §25 shapes stand; all client work that the
current credentials allow is implemented (§24/§25).


---

# Part V — Region-lock bypass and operational lessons

## 25. Region-lock bypass on macOS 26.6 (working end-to-end)

Machine boots to "Subscriber Unsupported Region" (direct CN IP). Full
bypass chain, all verified live:

1. **Signed payload**: `GET mask-api/v6_2/fetchConfigFile` with
   `X-Mask-User-Tier: SUBSCRIBER_UNLIMITED` through a non-CN egress
   (any US-egress SOCKS5 proxy works — fetches 164 KB, sig ECDSA P-256
   verifies against `CN=com.porcupine.config.signing.prod` leaf, 19
   tier-2 policies). Split wrapper fields into
   `NSPConfiguration/ProxyConfigurationData` +
   `NSPSignatureInfo/{signature,certificates,signatureAlgorithm=1}` —
   the cert array REQUIRES its `$class` (NSMutableArray UID) or NSP
   logs "No valid certificates to verify signed configuration".
   `diskVersion` MUST be 24 on this build (27 = PrivateRelayFix's
   macOS 27 value → "Saved disk version ... does not match latest
   supported version (24)" → config discarded).
2. **Etag**: server-minted base64; any stable string works (NSP only
   logs it on failure). Ours = sha256(config) b64.
3. **Tier force**: NSP's CSF subscription completion downgrades
   UserTier to FREE (NSNumber 1) even when canUse=true — live-hooked
   `setUserTier:` showed desc=@"1". policyblock now rewrites any tier
   arg to 2 (`TIERF` log lines).
4. **Do NOT post** `com.apple.networkserviceproxy.reset`: the reset
   handler logs "resetting configuration" + "Removed signature info to
   preference file" — it destroys the injected payload. csfgeo/guard
   no longer post it.
5. **DYLD env after reboot**: `launchctl asuser 501 setenv` fails from
   an SSH bootstrap ("Could not switch to audit session"). Working
   mechanism: a user LaunchAgent (the relayd daemon — itself a gui-session
   launchd job — applies `DYLD_INSERT_LIBRARIES` + `POLICY` via
   `launchctl setenv` at startup and restarts NSP, whose job inherits
   both at spawn.
6. **Status**: `Setting service status Active`, tier=2,
   tier2Policies=19, divert live (curl egress = relay CF exit PHX).

**Isolation findings**: the router nft `cdn_iso` drop only applies to
FORWARDED traffic — host-originated NSP flows (2620:149 ingress QUIC)
bypass it, so network-level vendor steering is impossible; egress
vendor is chosen server-side at the ingress. The Akamai path is
reached by registering its agent (cleared PreferredPaths for
CloudFlare/Fastly in NSPProxyAgentManagerPreferences → "Registered
Akamai proxy agent ... adding 3 tokens").

**PAT hook addresses** (current boot, NetworkServiceProxy.framework):
setCustomAttester 0x1bff25488, TokenRequest.init 0x1bff2340c,
handleTokenResponse 0x1bff28498, fetchToken 0x1bff254fc,
setBaaParameters 0x1bff02640, setAuthInfo 0x1bff02708, setTokenInfo
0x1bff026a4, setAuxiliaryAuthArrays 0x1bff0276c, setAccessTokenURL
0x1bff08c68. pat.js updated; arms cleanly on the live process. The
Akamai PAT mint fires on the next token refresh cycle (≤1h TTL) —
hooks are attached and will capture it into /tmp/patcap.log.

**Capture-session ops note:** the lldb h3-hook set (bphook2.dumpENC)
caused EXC_BAD_ACCESS in NSP (raw-memory read of a dead buffer) and
took the process down; do NOT attach llcmds2.txt to a long-lived NSP —
the frida PAT hooks alone are the stable channel. Runner must be root
(frida attach + NSP); supervised wrapper `/tmp/patwrap.sh` (service
`akamai-pat`) keeps exactly one root runner attached to the current
NSP pid and re-arms on respawn. Akitain PAT mint = at agent-init when
Akamai-only PreferredPaths are active (guard payload good.plist).

**Mode switching (off/allow/pin):** the takeover mode is decided in the
dylib constructor from env vars, which only exist at process spawn →
**NSP must be restarted after every mode change**: the takeover mode is
decided in the dylib constructor from env vars, which only exist at
process spawn. The relayd daemon owns the sequence: read
`[policy].mode` from config.toml → apply `POLICY` + `DYLD_INSERT_LIBRARIES`
via `launchctl setenv` (it runs as a gui-session launchd job, so its
launchctl lands in the domain that owns NSP — an SSH shell's
`launchctl setenv` lands in the WRONG launchd) → restart NSP. Debug
lesson: two builds silently failed (undeclared `g_takeover` after a
revert) and left the old binary in place — ALWAYS check clang's exit
status, and verify the constructor log line (`mode=… takeover=N pin=N`)
matches the expected mode before blaming NSP.

**off auto-disables (reverse of pin):** off mode forces UserTier to
FREE (1) — the mirror of allow/pin's tier=2 force. NSP then reports
Disabled, the divert tears down on its own, and any toggle-on flips
straight back off. Implementation: `our_force2` branches on
`g_takeover` — off forces 1, allow/pin force 2 (`TIERF force1/force2`
log lines).
