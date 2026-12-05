# iCloud Private Relay (iPR) — protocol notes

Reverse-engineering notes for an unofficial iPR client (MASQUE) — the iPR
sibling of [`usque`](https://github.com/Diniboy1123/usque) (Cloudflare WARP)
and [`firefox-vpn-client`](https://github.com/UjuiUjuMandan/firefox-vpn-client)
(Firefox VPN). Facts were measured live on this machine (macOS 26.6, arm64)
unless noted.

Sources: live probing (config fetch, TLS/QUIC probes, dyld shared-cache
strings), `NetworkServiceProxy.framework` + `/usr/libexec/networkserviceproxy`
strings, Kiesel & Classen *"Privacy Promises Unmasked"* (MobiHoc '25,
[doi:10.1145/3704413.3764416](https://doi.org/10.1145/3704413.3764416) —
architecture independently confirmed),
[tdrkDev/PrivateRelayFix](https://github.com/tdrkDev/PrivateRelayFix)
FINDINGS.md, net4people/bbs#87 + gfw.report, Apple's own docs.


# Part I — Protocol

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
    f1: kind (1 Apple ingress, 2/3 CDN per-vendor entries)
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

Redemption on the wire (captured — §8): the client sends
`proxy-authorization: PrivateToken token=<Apple PAT>` AND
`proxy-authorization: PrivacyToken token=<vendor RSABSSA token>` on the
same CONNECT, plus `sec-ch-geohash`. No challenge is ever sent — the
client must arrive with tokens in hand. `NSPPrivateAccessTokenFetcher`
mints via AppleMediaServices (AMS mediaToken, Mescal attestation) —
current macOS folds relay auth into Private Access Token infra; the
legacy RSABSSA `fetchAuthTokens` API is still present in config.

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

# Part II — Tokens & the macOS client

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

## 6. Tokens: stores, formats, capture

**Keychain stores** (service `com.apple.NetworkServiceProxy.ProxyToken`,
accounts = config vendor names: `Apple`, `Apple_2`, `Apple_Relay`,
`CloudFlare`, `CloudFlare_OHTTP_Relay`, `CloudFlare_OHTTP_Relay_Carry`,
`Fastly_OHTTP_Relay`) plus `…PrivateAccessTokens.Tokens` (Cloudflare PAT
issuers `dap.pat-issuer.cloudflare.com-dap-leader-apple-01/02-china`).

- Secret = hex text → binary **bplist NSKeyedArchiver** of
  `NSMutableArray<NSPToken>`: each NSPToken = `{tokenArray: [NSData],
  tokenExpirationDate (Apple epoch), salts, pairedTokenAccount}`.
- Blob formats:
  - CloudFlare/Akamai/Fastly vendor: **321 B** = `0x01 ‖ keyID(32) ‖
    message(32) ‖ RSA-2048 sig(256)` (HPI's `1‖keyID‖message‖sig`);
    18–30 tokens per key generation.
  - Apple: **354 B** = `0x00 0x02 ‖ keyID(32) ‖ (64 B) ‖ sig(256)` —
    RFC 9577-ish PAT with 2-byte token type 0x0002.
- `keyID` is an opaque issuer-assigned ID (≈ rotated-modulus prefix:
  Akamai `d0903328…` vs config modulus prefix `d0910004…`), NOT
  SHA256(SPKI). Cryptographic attribution: `d0903328…`=Akamai,
  `7bda8433…`=CloudFlare, `f2ce7cca…`=Fastly.
- Extraction (one-time user-approved ACL): `security find-generic-password
  -a <acct> -s com.apple.NetworkServiceProxy.ProxyToken -w`.
- **Capture without prompts** (durable): `tools/hooks/token_xpc.py` hooks
  `xpc_data_create` inside `networkserviceproxy`, filters length
  321/354 → the final token blobs as NSP builds proxy-authorization
  headers; a WiFi bounce + a little browsing yields 25–35 unique tokens
  in ~1 min. (`tools/build_bundle.py` turns the log into bundle.json.)

**The vendor-token flow does NOT blind.** Request f3 = N×256 B
PSS-encoded messages (EM = EMSA-PSS-ENCODE(SHA384(msg32), modBits−1,
salt48)); the issuer returns sig = EM^d directly. Verified: for captured
blobs, sig^e mod n == valid PSS-EM (trailer 0xbc, 48 B salt) under the
vendor's config token key; `saltsArray` in the store = `$null`.

## 7. The mint chain (fetchAuthTokens)

Request (NSURLSession in NSP, HTTP/3 to mask-api.icloud.com →
17.248.216.28, 200 in 458 ms):

```
POST https://mask-api.icloud.com/prod/v1/fetchAuthTokens
X-Mask-Subscription-Token: <JWT ES384>
X-Mask-User-Tier: SUBSCRIBER
Retry-Attempt: 0
X-Mask-Client-Info: <MacModel> <macOS;XX.Y;ZZZZZ>
Content-Type: (protobuf, 10594 bytes)
```

- **JWT**: payload `{"accountId":"<dsID>",
  "iss":"apple.cloud.subscriptions.p180","limit":1,
  "featureKey":"networking.privacy.subscriber","deviceId":"<UDID>",
  "iat":…,"exp":iat+86400,"jti":uuid,"drBuddyPartition":179}`; header
  `{"vid":2,"alg":"ES384","kid":…}`. 24 h validity, device-bound (UDID),
  minted by AuthKit on request
  (`-[AKAppleIDAuthenticationController
  fetchTokensWithAltDSID:tokenIdentifiers:completion:]`, akd → GSA); the
  token itself is an **AMS service token**
  (`-[AMSServiceTokenTask initWithAccount:serviceIdentifier:useCachedServiceToken:]`).
- **Body protobuf** (`research/fetchAuthTokens_body.bin`):
  ```
  f1 = 1                              authType (BAA_ANISETTE)
  f2 = attestation (2132 B)
     f1 = 71 B  ECDSA-P256 DER sig    (device BAA leaf key,
                                      Secure-Enclave-backed)
     f2 = 1502 B cert chain DER       "Basic Attestation User Sub CA11"
                                      leaf, OU "BAA Certification",
                                      CN=<64hex>, 30-day validity
     f3 = 551 B  root DER             "Basic Attestation User Root CA11"
  f3 = token request (8454 B)
     f1 = "https://mask.icloud.com:443"   origin
     f2 = 32 B  nonce/salt
     f4 = "Apple"                         issuer name
     f5 × 32 = 259 B blinded messages     (RSABSSA 2048-bit + 3 B framing)
  ```
- Response parsed by
  `-[NSPPrivacyProxyTokenActivationResponse readFrom:]`
  (tokenExpiryTimestamp, tokens[]).
- Auth strategy classes in the NSP binary: NSPAnonymousToken ("AnonToken"),
  NSPAnisette ("ANISETTE"), NSPBAA ("BAA"), NSPBAA_Anisette
  ("BAA_ANISETTE"); live config → BAA_Anisette. TokenActivationQuery:
  `f1 authType · f2 baaParameters · f3 tokenInfo · f4 authInfo ·
  f5 auxiliaryAuthArrays{authType,label,bytes}`.

**Variant matrix** (byte-exact replay of a captured request; JWT valid 24 h):

| Variant | Result | Meaning |
|---|---|---|
| A: byte-exact replay | **200**, 32×256 B RSA sigs | attestation not single-use; replay OK |
| F: replay + new nonce | 400 | request content is covered by the signature |
| G: replay + 30 (not 32) blinded msgs | 401 | attestation sig is bound to request content |
| B: authType=1, no attestation | 401 | BAA mandatory for type 1 |
| D: authType=2, no attestation | 401 (not 400) | authType=2 is valid; needs other creds |
| C/E: authType=0/3 | 400 | invalid types |

⇒ fresh tokens for authType 1 need a fresh Secure-Enclave signature each
mint. authType 2 (anisette-only) is accepted by the issuer; its body
format is the one remaining unknown. Portable prerequisites: Apple ID
sign-in (SRP-6a + 2FA + anisette — prior art exists in Rust) and the AMS
service-token JWT.


## 8. Redemption format — captured from live traffic

Captured via lldb on Safari's WebKit.Networking helper (breakpoints:
`nghttp2_submit_request`, `nw_http3_stream_send_fields`,
`lsqpack_huff_decode`, `nw_masque_add_extra_headers_to_request`,
`nw_masque_get_cached_geohash_value`). Artifacts: `research/h3dump.log`,
`research/h2dump.log`.

The real request (HTTP/3 CONNECT to ingress, per destination):

```
:method: CONNECT
:authority: cp4.cloudflare.com:443
proxy-authorization: PrivateToken token=<b64url unpadded — Apple PAT blob,
                       354 B, starts 00 02 ‖ keyID ‖ … ‖ sig256>
proxy-authorization: PrivacyToken token=<b64url unpadded — vendor RSABSSA
                       token, 321 B, starts 01 ‖ keyID ‖ message ‖ sig256>
sec-ch-geohash: <4-char geohash>
```

- **Two authorization headers on one request** — one per hop
  (PrivateToken = Apple ingress, PrivacyToken = vendor egress); ingress
  validates/forwards.
- No `key-id` parameter. Tokens are reused across requests within the
  session (Apple's "single-use" claim is false at session granularity).
- `sec-ch-geohash` = server-geolocated 4-char geohash.
- In-flight tokens die with their session; re-extract from the Keychain
  per attempt.

## 9. Transport selection & rotating SNI

- Apple ingress is **h3/QUIC-only, RPK mandatory**. The TCP/443 gateway at
  `17.248.195.29` answers CONNECT with `AppleHttpServer` 400s (not a relay
  ingress); `mask.icloud.com:443` is h3-only.
- Vanilla ClientHellos (curl/openssl) → `alert 40 handshake_failure` from
  `mask-h2.icloud.com:443`; `openssl s_client -enable_server_rpk` →
  handshake OK, and the presented RPK byte-matches config f3 for the
  Apple ingress. ⇒ the client MUST speak RFC 7250 RPK and pin to config f3.
- Native h3 ClientHello (decrypted QUIC Initial, `research/native.pcap`):
  ALPN h3, groups ONLY 0x11ec (MLKEM768X25519), key_share 0x11ec+0x001d,
  sig_algs only ecdsa_secp256r1_sha256, ext 20
  `server_certificate_type = 0x02` (RPK offer). Our rustls RPK hello is
  accepted as-is (no fingerprint gate on the h3 ingress).
- The active native h2-fallback data path uses a **rotating, obfuscated
  per-session SNI** (observed `-vm.w24ho41a5jjrp4.sru`, 22 chars) — not
  `mask-h2.icloud.com`; the name comes from a dynamic channel (likely the
  OHTTP-encrypted fetchPreferredPath/config response). The h2 ingress edge
  gates on the ClientHello fingerprint: Go's crypto/tls and Apple's own
  stack pass; byte-identical flights from rustls/openssl/boring tarpit.
- Our emission route (tokio-boring): pass the rotating name as the
  **connect domain** (`tokio_boring::connect(cx, <rotating-name>, tcp)`) —
  client SNI comes solely from the preset hostname; per-SSL SNI overrides
  after `configure()` do not work. With GREASE disabled
  (`set_grease_enabled(false)`) the boring hello matches Apple's extension
  set exactly (`[0,23,65281,10,11,35,16,13,51,45,43]`, same order, MLKEM1024
  first in key_share, 1493 B).


---

# Part III — The Rust data plane

## 10. Two-hop topology & CONNECT styles

h2/TCP sessions to a relay edge multiplex **two CONNECT styles**:

1. **Chaining CONNECT** (build the multi-hop): `:method: CONNECT`,
   `:authority: <next-relay>:port`
   (`q1.us-pst.gh-g.v1.akaquill.net:443` |
   `us-pst.exp.fastly-masque.net:2495` | `cp4.cloudflare.com:443`),
   `listener-association: <fresh UUID per CONNECT>`, `priority: i`,
   `proxy-authorization: PrivateToken token=<Apple PAT, lead 00 02>`.
2. **Origin CONNECT** (data): `:method: CONNECT`,
   `:authority: <origin>:443`, `priority: i`,
   `proxy-authorization: PrivacyToken token=<vendor RSABSSA 321 B>`
   (CF/Akamai) or `PrivateToken` PAT (Fastly), `sec-ch-geohash: "wx4f"`.
   After the first stream on an h2 session, later streams OMIT the token.

**Proven Apple-ingress path** (h3/QUIC, `src/masque.rs` + vendored rustls):

1. QUIC to `mask.icloud.com:443` — vendored-rustls RPK verifier
   (`OfferRpk`, ALPN h3) over quinn + quinn-proto; **8-byte Initial DCID**
   (several edges drop 20-byte CIDs); bind a socket matching each remote's
   family (v4/v6) or the ladder's first v6 remote bounces.
2. h3 crate (0.0.8) + h3-quinn for the request stream (hand-rolled h2
   framing/QPACK fails with H3_SETTINGS_ERROR; the crate emits correct
   control/SETTINGS/QPACK streams).
3. `CONNECT` with **exactly ONE `proxy-authorization` (Apple PAT,
   PrivateToken)** to `https://<egress-edge>` → **200** with
   `proxy-status: PrivacyProxy; next-hop="<egress IP>:2495"`. Both auth
   headers together → 401 `proxy_internal_response`; zero → 401. The exit
   vendor token belongs on the chained egress hop.
4. Inner TLS ClientHello of the origin on the bidirectional stream → the
   ServerHello flight returns through the relay: Rust → Apple ingress →
   CDN egress → origin, end-to-end.


## 11. Transport matrix (final)

| cell (ingress→egress, transport) | result |
|---|---|
| Fastly→Fastly, **h2** (TCP 2495) | ✅ 200 + real origin flight, repeatable |
| Fastly→Fastly, **h3** (UDP 2495) | ✖ edge closes the connection on any CONNECT (H3_GENERAL_PROTOCOL_ERROR) with any token — no CONNECT service on Fastly h3 |
| CloudFlare→CloudFlare, **h2** (TCP 443) | ✅ 200, repeatable |
| CloudFlare→CloudFlare, **h3** (UDP 443) | ✅✅ 200 + `proxy-status: Cloudflare-Proxy; next-hop=…` + real origin flight, repeatable |
| Akamai→Akamai, **h2** | ✖ edge accepts the h2 session (TLS + SETTINGS + WU ack) but drops the CONNECT — token-gated refusal state (swat test with an Apple PAT returns the same opaque block `48 82 68 01`, so the edge parses CONNECTs) |
| Akamai→Akamai, **h3** (UDP 443) | ✖ CONNECT → 400 with an empty header block, for ANY method (GET too, no token), while the identical GET on cp4 answers 403 → edge-side h3 request-path gate |
| Apple→Fastly, **h3** | ✅ 200 + `next-hop fastly:2495` + real origin flight |
| Apple→CF, **h3** | ⚠ CONNECT 200 + next-hop CF:443, but the raw pipe hits CF's TLS:443 (CF masque is QUIC-only) → structurally unsupported this way |
| Apple→Akamai, **h3** | ✖ chained to the same refusing Akamai edge state |
| Apple ingress, **h2** entry | ✅ (Dec 5, 16:24) ingress is NOT a different service: the 400 came from `:authority`=origin. The h2 ingress CONNECT must target the **egress edge** (`:authority`=exit edge host:port) carrying the Apple PAT — exactly the h3 chained shape (`dial_chained` h2 hop-1 via `tls_to_edge`). UDP-block fallback proven by NSP live (SNI `mask.icloud.com`, ALPN h2, PQ keyshare X25519MLKEM768). End-to-end: ingress CONNECT 200 → inner TLS to CF edge → h2 CONNECT to origin with CF token → real origin flight (204). |

All three ✖/⚠ cells are **edge-side**: our bytes are accepted at the
transport layer and refused at the relay layer (the archived Go client
showed identical behavior, ruling out our stack). Edge QUIC listeners
verified with 8-B DCID: Fastly :2495 + :443, CF cp4 :443, Akamai q1 :443
(multi-IP; staging IPs give wrong-SNI handshake failure 112), Apple mask :443.

> The operator-facing version of this matrix (what works out of the box,
> which route to pick) lives in README.md → *Supported relay routes*.

## 12. The native edge ladder

Router nft isolation (drop counters on the forward chain, NSP watched with
the capture dylib disarmed) shows the native client's ladder:

1. `mask.icloud.com` h3 — v6 `2620:149:af1/af6::10:443` (v4 `17.248/16`)
2. Akamai relay v6 — `2a02:26f7:168:0/1::ace0:…:443`
3. Cloudflare relay v6 — `2606:4700:10::6814:…:443`
4. Akamai relay v4 — `172.224.208.71:443`

- ISOLATE-CLOUDFLARE (drop Apple+Fastly): the ladder continues — Akamai v6
  + CF v6 dials leave the Mac, then drop at the router. ISOLATE-APPLE
  (drop all CDNs): the mask QUIC handshake completes (Initial + 1-RTT).
  FORCE-H2 (drop all relay UDP): h3 retries only; **no TCP fallback dial
  from a cold NSP state** — the historical mask-h2 capture came from a
  warm/cached session.
- The router's `cdn_iso` drop only applies to FORWARDED traffic —
  host-originated NSP flows bypass it, so network-level vendor steering is
  impossible; egress vendor is chosen server-side at the ingress.

## 13. The real NSP request shape (captured verbatim)

Frida hooks (`nw_http3_stream_send_fields` + `lsqpack_enc_enc_str`) on NSP.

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
- the token is the **PrivacyPass device PAT**, NOT the RSABSSA vendor
  tokens; `proxy-authorization` is sent twice with the same PAT


---

# Part IV — Region-lock bypass (macOS 26.6, working end-to-end)

The machine boots to "Subscriber Unsupported Region" (direct CN IP). The
bypass chain, all verified live:

1. **Signed payload**: `GET mask-api/v6_2/fetchConfigFile` with
   `X-Mask-User-Tier: SUBSCRIBER_UNLIMITED` through a non-CN egress
   (any SOCKS5 proxy works — fetches 164 KB, sig ECDSA P-256 verifies
   against the `CN=com.porcupine.config.signing.prod` leaf, 19 tier-2
   policies). Split the wrapper into
   `NSPConfiguration/ProxyConfigurationData` +
   `NSPSignatureInfo/{signature,certificates,signatureAlgorithm=1}`:
   the cert array REQUIRES its `$class` (NSMutableArray UID) or NSP logs
   "No valid certificates to verify signed configuration"; `diskVersion`
   MUST be 24 on this build (27 = the macOS 27 value → config discarded).
2. **Etag**: any stable string works (NSP only logs it on failure); ours
   = sha256(config) b64.
3. **Tier force**: NSP's CSF subscription completion downgrades UserTier
   to FREE (NSNumber 1) even when canUse=true. The policy dylib
   rewrites tier args (off mode → 1, allow/pin → 2; `TIERF` log lines).
4. **Never post `com.apple.networkserviceproxy.reset`**: the reset
   handler destroys the injected payload.
5. **Env at spawn**: `launchctl asuser 501 setenv` fails from an SSH
   bootstrap ("Could not switch to audit session"). Working mechanism: the
   relayd daemon — itself a gui-session launchd job — applies
   `DYLD_INSERT_LIBRARIES` + `POLICY` via `launchctl setenv` at startup
   and restarts NSP, whose job inherits both at spawn.
6. **Status**: `Setting service status Active`, tier=2, tier2Policies=19,
   divert live (curl egress = relay exit).

## 14. Policyblock: takeover control

`tools/policy/policy.dylib`, injected into NSP via
`DYLD_INSERT_LIBRARIES` (fat arm64+arm64e; constructor log line
`mode=… takeover=N pin=N` is the source of truth).

| mode (`POLICY` env) | effect |
| --- | --- |
| `off` | stubs the 4 policy installers (`addObliviousProxyAgent`,
  `addProxiedContentAgent`, `addPreferredProxy`,
  `addNetworkDiscoveryProxyAgent`) — NSP still fetches/mints but the
  kernel flow-divert never installs; any toggle-on flips straight back
  off (tier forced FREE) |
| `allow` | capture-only; the Settings toggle works both ways |
| `pin` | takeover pinned: the Settings toggle cannot turn it off
  (remove*/disable paths stubbed; tier forced SUBSCRIBER) |

- NSP must be restarted after every mode change (mode is decided in the
  constructor from env, which only exist at spawn); the relayd daemon
  does the env apply + restart.
- The dylib also **intercepts the config fetch** and serves a known-good
  snapshot, killing the region-regression loop where a fake-IP-splittered
  mask-api would return the stripped CN config.
- Mint capture: REQ/RNG/SIG lines log the token request body, the
  32-byte `SecRandomCopyBytes` outputs and the activation signatures
  (`tools/build_mint_bundle.py` assembles them into a bundle).

## 15. PAT hook addresses (current boot, NetworkServiceProxy.framework)

setCustomAttester 0x1bff25488 · TokenRequest.init 0x1bff2340c ·
handleTokenResponse 0x1bff28498 · fetchToken 0x1bff254fc ·
setBaaParameters 0x1bff02640 · setAuthInfo 0x1bff02708 ·
setTokenInfo 0x1bff026a4 · setAuxiliaryAuthArrays 0x1bff0276c ·
setAccessTokenURL 0x1bff08c68. The frida hooks (tools/hooks/pat.js) arm
cleanly on the live process; the Akamai PAT mint fires at agent-init when
Akamai-only PreferredPaths are active. Do NOT attach the lldb h3-hook set
to a long-lived NSP (it crashed the process); frida PAT hooks are the
stable channel, runner must be root.


## §14 bplist int-encoding fix — pin mode fully operational (Dec 5 morning)

ROOT CAUSE of the decode failure: `src/bplist.rs` wrote `$version=100000`
with an 8-byte-int marker (0x13) but only 4 bytes of body; NSKeyedUnarchiver
read past the object into the next one → `$version=429498324488014` →
"incomprehensible archive version" → payload discarded, 5-byte stub written,
every NSP spawn. plistlib tolerates the malformed object — offline tests
always passed. Fixed: 0x12 (4-byte) for the u32 range, 0x13 only for i64.

Verified after fix:
- domain payload: NSPConfiguration (163374 B) + NSPSignatureInfo (2613 B),
  both $version=100000, decoded by NSP with no errors.
- NSP Active; tokens minted for ALL vendors ("Apple/Fastly/CloudFlare/…
  tokens added"); policyblock dumps the stores to the unified log
  ([pb-cap] STORE|<acct>|<len>|cNNN/MMM).
- `tools/extract_stores.py` reassembles those dumps → tokens/bundle_fresh.json
  (9 stores, 322 tokens, expiries).
- relayd test + SOCKS5 e2e with the fresh bundle: Fastly 200, CF 200,
  socks5 :18083 → relay egress (loc=US).
- mode=pin stable for minting; installers stubbed → no NEW kernel divert
  policies. OPEN: curl direct still shows a relay egress (2a09:bac5) — the
  stale kernel policies from the pre-policyblock era were never removed
  (pin stubs the remove* paths too) — one-time cleanup: mode=off cycle, or
  trace which layer intercepts the direct curl (system egress is proxied
  through the user's own stack, so attribute carefully).

## 16. Kernel divert lifecycle — how to kill it (verified Dec 5, 13:02)

All observed live on macOS 26.6 (25G72), NSP pids 19287→31792:

1. **The divert outlives the NSP process.** SIGTERM on an Active NSP does
   NOT release the kernel flow-divert: the data path stays programmed
   (curl still egresses via the relay minutes later, with NO networkserviceproxy
   running). NE session teardown ≠ flow-divert release.
2. **The orphaned divert then rots.** With no userspace servant, connects
   through it eventually fail with `connect ... port 80 ... failed:
   No such file or directory` (ENOENT from flowdivert with no handler) —
   the worst state: neither direct nor relay works. Plain HTTP is fully
   captured, so nothing can connect on port 80 at all.
3. **pin-mode stubs make the divert immortal.** With POLICY=pin the dylib
   stubs the remove*/disable paths of NSPPrivacyProxyPolicyHandler in
   EVERY NSP instance → no process can ever tear the divert down. The
   divert survived 4+ NSP respawns while pin was set.
4. **A fresh NSP spawn RECONCILES — under three conditions** (all verified
   at 13:02, local IP restored, connects OK):
   a. pin stubs OFF — `POLICY` unset (daemon `apply_mode` in off mode does
      `launchctl unsetenv POLICY` from the GUI domain);
   b. a VALID on-disk payload — the spawn must pass signature validation
      (`SecKeyVerifySignature`); a spawn that fails ("Unable to verify …")
      or has no config just defers its fetch ("path is not satisfied",
      retry 86400 s) and never reconciles the stale session;
   c. desired state Disabled — tier forced to 1 (off-mode dylib force,
      `TIERF tier=1 ok`) → the fresh NSP adopts the NE session, sees
      Disabled, removes the divert.
5. **Verified kill procedure**: valid goodconfig payload installed →
   `launchctl unsetenv POLICY` (or daemon mode=off reload) →
   `pkill -x networkserviceproxy` + `launchctl kickstart -k`-free kickstart
   → fresh spawn validates, reconciles, goes Disabled →
   `curl -4 cp.cloudflare.com/cdn-cgi/trace` shows the local ISP IP.
6. "Adding policies for oblivious agent …" log lines are OHTTP agent
   registrations, NOT the divert. The divert probe is the curl above:
   local IP = no divert; relay/US IP = divert up; ENOENT = orphaned divert.

This resolves the §14-era OPEN item: the mode=off cycle does clean the
stale divert — but only because off mode unsets POLICY (stubs off) AND
keeps a valid payload on disk so the fresh spawn reconciles instead of
deferring. A no-payload off state leaves orphans in place.

7. **The iPR Settings toggle is ACCOUNT-level state, separate from NSP.**
   A valid payload + POLICY=pin + NSP validation does not flip it, and a
   Disabled NSP *reports* "service Disabled" upward via
   `-[NSPServiceStatusManager reportServiceDisabledShouldReport:]` — the
   account stack then syncs the toggle OFF (the Settings switch shows
   off even while the divert works). Fix (verified 13:22–13:24): in off
   mode the dylib stubs that one report method. NSP still transitions
   to Disabled internally (the reconcile — the divert kill — runs in
   the status-change handler), but the account never hears "Disabled",
   so the toggle stays ON and a pin reload re-engages the divert with
   NO manual toggling. Note the Settings pane caches its state: quit
   System Settings (Cmd+Q) and reopen to see the true account state.
8. **Kill verified twice**: 13:02 from the orphaned-ENOENT state
   (manual pkill+kickstart), and 13:06 from a fully-serviced Active
   divert via the real acceptance gesture (config.toml mode=off →
   bootout+bootstrap relayd → apply_mode unsets POLICY → NSP respawns,
   validates the Rust-built payload, tier forced to 1, reconciles →
   curl shows the local ISP IP both times).
9. **The installer-stub off variant is a DEAD END.** Stubbing the four
   add* policy installers in off mode (NSP stays Active, status 6,
   0 policies) does NOT remove an established divert: the spawn-time
   reconcile only re-adds oblivious agents; divert policies that match
   the desired state are left untouched. The 13:16 "success" of that
   variant was a misattribution — the divert was already dead from the
   13:06 Disabled kill. The Disabled transition is the only proven kill.
10. **Full self-contained cycle, verified 13:22→13:24**: off reload →
    `blocked 1` (report stub) + tier forced 1 → Disabled reconcile →
    curl local IP; pin reload → tier forced 2, `SecKeyVerifySignature`,
    "Setting service status Active" → divert auto-engaged, curl relay
    IP — zero manual interaction, and the iPR toggle stayed ON
    (confirmed in Settings after a fresh pane open).

## 18. pf interaction model (Dec 5, 15:05 — verified)

Enabling pf with rules that block the mask endpoints does NOT flip the
iCloud Private Relay toggle. Verified semantics:

1. **pf ON → NSP status `System Incompatible`** (the "Setting service
   status …, previous service status …" transition) → the Settings
   Private Relay sheet shows **"Unavailable — Your system has
   extensions or settings installed that are incompatible"** and macOS
   posts the "Private Relay Unavailable" notification.
2. **The toggle itself stays ON (blue)** the entire time — the earlier
   "iPR turns itself off with pf" observation was the STATUS display,
   not the toggle.
3. **pf OFF → NSP returns to Active on its own** ("Setting service
   status Active, previous service status System Incompatible") — the
   tunnel re-establishes without any manual interaction.
4. **The Settings pane caches its state**: after a pf cycle it keeps
   showing "Unavailable" until System Settings is quit (Cmd+Q) and
   reopened. The live state is what `curl -4
   cp.cloudflare.com/cdn-cgi/trace` reports, not the pane.
5. The pf→incompatible DETECTION is **hooked off** (Dec 5, 15:16):
   `-[NSPServiceStatusManager reportSystemIncompatibility]` is the
   exact call that flips the status (found by enumerating NSP's own
   classes for /error|fail|incompat|status|report/ methods, then
   verified with a live Interceptor.replace during a pf cycle).
   `policy.dylib` now stubs it in ALL modes (`our_reportSystem-
   Incompatibility`): pf on → swallowed (NOINCOMPAT in the unified
   log, 2 calls typical) → status stays Active → pf off → tunnel
   auto-recovers. pf is freely usable as a capture-window tool.
6. Practical capture recipe: pf on → mask QUIC dies (capture window,
   NSP stays Active thanks to the stub) → pf off → NSP re-dials under
   armed hooks. The Settings pane may need a restart afterwards; the
   service does not.

## 17. Producing native "Not Supported" — full recipe (verified 13:36, refined 18:47)

To reproduce the native "Not Supported" state on demand
(`tools/goodconfig/install_cn_stub.py`). **Four gates, all mandatory —
miss one and NSP re-supports itself within seconds:**

1. **Stop the relayd daemon** — in allow mode it detects the 0-tier-2
   stub as "unhealthy" within seconds and reinstalls the goodconfig
   (its 1 s self-heal loop; same guard model as PrivateRelayFix):
   `launchctl bootout gui/501/relayd`
2. **Tear the divert down FIRST** (`launchctl setenv POLICY off`,
   restart NSP, verify `curl trace` = home CN IP). If the divert is
   still up, NSP's own config/token refetch rides the tunnel → source
   IP = US relay egress → the server hands back the US config → NSP
   re-supports itself instantly (observed 18:29–18:32: stub install
   reverted within ~60 s; US-PST config etag `9c5f17a0` in the domain).
   This self-sustaining loop IS the "Supported persists across
   reboot" mechanism.
3. **The stub only comes from a DIRECT fetch (CN egress)** — both
   daemon routes egress supported regions (`[goodconfig]` proxy =
   nexus:1681 → US; own SOCKS listener → US); only a direct no-proxy
   fetch returns the 0-tier-2 stub. The script fetches direct,
   verifies the signature, installs with the same `build_payload`.
4. **Import the stub as user 501, never via sudo** — `sudo defaults
   import` writes ROOT's defaults domain, invisible to NSP (uid 501);
   the 18:37 attempt failed silently that way. Sequence (§16 order):
   - `pkill -x networkserviceproxy` (SIGTERM → exit-flush lands)
   - sleep 3
   - `defaults import com.apple.networkserviceproxy /tmp/cn_stub.plist`
     **as the console user (no sudo)**
   - `launchctl kickstart gui/501/com.apple.networkserviceproxy`
 5. **POLICY=allow, toggle ON** — the dylib must be passive. With
   `POLICY` unset/off the tier force drives plain *Disabled* — no
   Unsupported indicator. With `POLICY=allow` (pass-through, nothing
   stubbed) the stub yields "Setting service status Subscriber
   Unsupported Region" — the native state, toggle ON.

Verify:
- `defaults export com.apple.networkserviceproxy -` → the stub etag
  (`Ory0QVf…`) present as a `$objects` STRING (not inside the big
  config blob — string-level search only)
- NSP log: Subscriber Unsupported Region; NO divert
- `curl trace` = home CN IP
- `NSPLastGeohash` in the domain = NSP's real Core Location cell
  (a 4-char CN cell; decode withheld — identifies the home region)

Restore normal operation: `launchctl bootstrap gui/501
~/Library/LaunchAgents/relayd.plist` (daemon back, mode=allow
reinstalls the goodconfig → Active; the clip = §17 step 3 of goal-1:
fetch via proxy route → US config, 19 tier-2 policies →
`SecKeyVerifySignature` + `Adding policies for proxied content` →
toggle XPC re-read → Active, curl shows the relay egress).

## 20. CN-exit investigation (Dec 5–6, ongoing — observations only)

Raw observation log. No conclusions; sensitive identifiers sanitized.

**Mechanisms established:**
- Region-lock bypass: pinning `mask-api.icloud.com` in the router's
  dnsmasq to the SNI-proxy path (a supported-region fetch egress)
  makes NSP fetch the supported-region config → Active. Only
  mask-api needs pinning; `gateway.icloud.com` is the fresh-spawn
  fetch host, `mask.icloud.com`/`mask-h2` are ingress only.
- NSP resolves via mDNSResponder (dnssd) and **ignores `/etc/hosts`**
  (wire-proven: with hosts pins set, NSP dialed the real
  mask-api/mask ingress addresses).
- The dylib's legacy CFGFAIL interception (synthetic -1001 on
  fetchConfigFile) caused the earlier fetch failures; now mode-gated
  (POLICY_FETCHFAIL).
- A system HTTP proxy present on the Mac silently kills the divert.
- Token re-mint: `POLICY_TOKENPURGE=1` deletes the ProxyToken
  keychain stores at NSP spawn (SecItemDelete inside NSP); the
  fetch-token flow re-mints everything (~1 min).

**Geohash provenance (lldb capture, artifacts in research/):**
- NSP sends `sec-ch-geohash: "<4-char cell>"` — quoted, per-flow,
  on every CONNECT (via `nw_http2_submit_message` /
  `lsqpack_enc_enc_str` hooks).
- Value source: `NSPPrivacyProxyLocationMonitor.geohashFromLocation`
  (Core Location → standard geohash), cached via
  `nw_masque_get_cached_geohash_value`, stored as `NSPLastGeohash`.
- The observed value varies across sessions (`<home-cell-A>`,
  `<home-cell-B>` — both decode to the home region) and matches the
  value relayd injects via POLICY_GEOHASH byte-for-byte.

**Exit observations (route sweep, home-cell geohash):** every working
route exits US-geolocated IPs (Akamai `2a02:26f7`, Fastly
`2a04:4e41`, Cloudflare `2a09:bac` / `104.28.x`). One controlled
cell (`9q8`, a covered metro) matched twice: exit geolocated to that
metro.

**External datapoints (not yet reproduced here):**
- A third-party user's relay exit = a Cloudflare IP geolocated to
  **their own (unsupported) region** — the geolocalization mechanism
  working for a covered-but-unsupported geo.
- A community report (Oct 2024): after the first
  unsupported→supported flip the assigned exit still reflects the
  unsupported region; a manual toggle re-assigns.
- One historical local "CN exit" observation decodes to the home
  ISP's address — direct-traffic artifact candidate (divert gap).
- `2a09:bac` = Cloudflare range (corrected attribution).

Open questions: the exact trigger for a per-user-localized exit
assignment; whether the local-region exit requires a state reset
(token re-mint timing, dwell) or a specific fetch path; pool
coverage for CN cells.
