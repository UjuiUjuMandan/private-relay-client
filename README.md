# private-relay-client

Unofficial **iCloud Private Relay** client (MASQUE) — the iPR sibling of
[`usque`](https://github.com/Diniboy1123/usque) (Cloudflare WARP) and
[`firefox-vpn-client`](https://github.com/UjuiUjuMandan/firefox-vpn-client) (Firefox VPN).

Complements [`PrivateRelayFix`](https://github.com/tdrkDev/PrivateRelayFix),
which fixes the Private Relay geolocation block on the *system* side — this
project instead builds a client-side relay (no system takeover), and its token
pipeline leans on PrivateRelayFix's defaults snapshot for config coherence.

A Rust daemon (`relayd`) that tunnels TCP (and UDP-over-TCP) through Apple's
Private Relay edges using MASQUE-style CONNECT, authenticated with **bearer
tokens exported from a subscribed Mac**. No macOS needed at runtime; any OS
with a recent Rust toolchain builds it.

```
apps → SOCKS5 (18083) → CONNECT (PrivateToken/PrivacyToken) → relay edge → origin
```

> **Research lineage.** The protocol was reverse-engineered independently in this
> repo (`RESEARCH.md`); the architecture matches the peer-reviewed study
>
> **Kiesel, H.; Classen, J.: "Privacy Promises Unmasked: A Comprehensive Study of
> Privacy Proxies for the Masses."** ACM MobiHoc '25.
> https://doi.org/10.1145/3704413.3764416 (open access; talk: *TrustMeRelay?*
> [media.ccc.de/v/camp2023-57214](https://media.ccc.de/v/camp2023-57214-trustmerelay_investigating_apple_s_icloud_private_relay);
> artifacts: https://github.com/mowisec/privacy-proxy)
>
> which independently confirms: tokens are reusable within an HTTP session (contradicting
> Apple's single-use claim), tokens are portable bearer credentials, and geolocation
> is spoofable via valid tokens.

A local Apple → Cloudflare test also observed reuse across separate relay
sessions. Before the first scheduled Keychain re-export, `relayd` logged
161 successful SOCKS5 CONNECTs, each with a fresh HTTP/3 ingress and HTTP/2
egress session. The bundle stayed the same and neither token expired or was
rejected, so the client kept selecting the same token for each hop during
that interval. This result covers the tested route and time window.

## Status

| Piece | State |
| --- | --- |
| Config fetch/verify/parse (keyed, `X-Mask-User-Tier`) | ✅ `tools/fetch_config.py` |
| RFC 7250 raw-public-key TLS pinning (h3 + vendored-rustls mimicry) | ✅ verified live |
| **CONNECT wire format** (h2/h3 + token header + `sec-ch-geohash`) | ✅ captured verbatim from Apple's own client |
| **End-to-end tunnel** (CONNECT → real TLS 1.3 → HTTP through relay) | ✅ proven daily (Fastly/Cloudflare/Akamai edges) |
| Token bundle export from Mac (companion) | ✅ `tools/keychain_export.py` (standard Keychain access) or `tools/hooks/token_xpc.py` (live capture) |
| **Rust client: SOCKS5 + MASQUE** | ✅ working (`relayd`) |
| Single-launchd daemon (`relayd daemon`) | ✅ SOCKS5 + policy watcher + periodic goodconfig install |
| Known-good config installer (pure Rust: fetch → ECDSA verify → bplist build → `defaults` import) | ✅ `src/goodconfig.rs` + `src/payload.rs` |
| Binary-plist reader/writer | ✅ `src/bplist.rs` (validated against live NSP exports) |
| Self-minting tokens off Apple hardware | ❌ **impossible** — issuance is gated on Secure Enclave attestation (mTLS client cert `PrivacyProxy-*-ucrt` for the TOKEN path; SE-signed BAA block for the BAA path). See RESEARCH.md §11. |

## Supported relay routes

Verified live (end-to-end CONNECT with real tokens → real origin
flight). The route = ingress edge → egress edge, per the vendored
tokens in `tokens/bundle.json`:

| route | status | notes |
| --- | --- | --- |
| **Cloudflare → Cloudflare, h3** (UDP 443) | ✅✅ best | 200 + `proxy-status` + real origin flight; repeatable |
| **Cloudflare → Cloudflare, h2** (TCP 443) | ✅ | repeatable |
| **Fastly → Fastly, h2** (TCP 2495) | ✅ | 200 + real origin flight |
| **Fastly → Fastly, h3** (UDP 2495) | ❌ | edge closes any CONNECT (`H3_GENERAL_PROTOCOL_ERROR`) — no h3 CONNECT service |
| **Akamai → Akamai, h2** | ✅ | 200 + tunnel + real origin flight (204) — the earlier ❌ was a **stale-token artifact**; re-verified with a fresh bundle |
| **Akamai → Akamai, h3** (UDP 443) | ❌ | CONNECT → 400 with an empty header block, for ANY method (GET too, no token), while the identical GET on cp4 answers 403 → edge-side h3 request-path gate |
| **Apple → Apple-native, h2** (chained) | ❌ | ingress 403s any CONNECT with `:authority` = apple-relay (not on the ingress CONNECT allowlist — cp4/fastly 200, apple-relay 403; PAT-only, dual-token, PAT-only-single-hop all 403) |
| **Apple → Apple-native, h3** (chained masque) | ❌ | the native §25 CONNECT-UDP masque shape (RFC 9298 `:path`) → 403: the masque gate requires a **PrivacyPass device PAT** (SE-gated issuance — same wall as §11 self-minting); our PrivateToken is valid for plain CONNECT but not for the masque hop. Also fixed: the masque path was malformed (`{host:port}` segment → 400) — RFC 9298 `{host}/{port}/` now in `dial_quic` |
| **Apple → Akamai, h2** (chained) | ✅ | 200 + `next-hop="2606:4700::6810:85e5"` + tunnel + origin flight — with FRESH Akamai tokens (`b2a20c50`); the earlier token-gated refusals were stale-token artifacts |
| **Apple → Akamai, h3** (chained) | ❌ | hop-1 200, inner TLS to akaquill negotiates h2 + cert-verify ok, then **peer closes without close_notify** (2× consistent) — the Akamai inner edge drops the raw-pipe session |
| **Apple → Cloudflare, h2** (chained) | ✅ | verified end-to-end: h2 ingress CONNECT cp4 → inner TLS (RPK) → h2 CONNECT origin (CF token) → real origin flight (204). The UDP-block fallback NSP itself uses |
| **Apple → Cloudflare, h3** (chained) | ✅ | hop-1 200 → inner TLS → CONNECT origin → real origin flight (204) — the earlier "CF masque is QUIC-only" verdict was a stale-token artifact |
| **Apple → Fastly, h2** (chained) | ✅ | hop-1 200 + `next-hop=[2a04:4e42:fd0::945]:2495` → inner TLS (CA) → h2 CONNECT origin → 204 |
| **Apple → Fastly, h3** (chained) | ✅ | 200 + `next-hop fastly:2495` + real origin flight |

Practical picks (`--vendor` / `--entry apple --exit <vendor>`):
- `--vendor CloudFlare` — the default; h3 single-hop, most reliable
- `--vendor Akamai` — h2 single-hop (fresh tokens required — Akamai PATs go stale hard)
- `--entry apple --exit cloudflare|akamai|fastly` — the chained two-hop with Apple PAT ingress, h3 or the h2 fallback
- Apple → Apple-native is **walled**: the ingress 403s apple-relay
  CONNECT targets, and the native §25 masque hop requires a
  PrivacyPass device PAT (SE-gated). NSP's own default route remains
  Apple-exclusive; relayd's `--exit apple` implements the shapes and
  documents exactly where the walls are.

**Token freshness dominates the matrix**: with a stale bundle the
Akamai cells (and the Apple→Cloudflare h3 chain) all flip to
refusals/401s. Refresh the bundle (`tools/refresh_bundle.py`) before
judging a route.

Full protocol-level detail (including the edge-side failure signatures)
in RESEARCH.md §11.

## Architecture

```
subscribed Mac (token capture, one-off)         this machine
┌──────────────────────────┐                    ┌──────────────────────────────────────┐
│ networkserviceproxy      │  tokens/bundle.json│ relayd daemon  (one launchd job)     │
│  → DP/file Keychain      │ ────────────────▶  │  ├─ SOCKS5 :18083 → MASQUE CONNECT   │
│    (com.apple.           │  (tokens + BAA)    │  ├─ policy watcher: config.toml      │
│     networkserviceproxy) │                    │  │   [policy].mode → POLICY env →    │
└──────────────────────────┘                    │  │   NSP restart                     │
      + policy.dylib (injected)            │  └─ goodconfig loop: fetch → verify  │
         dumps token stores to the unified log  │      → build → install payload       │
                                                 └──────────────────────────────────────┘
```

Token flow: Apple issues tokens to the subscribed Mac (Secure Enclave-gated). Tokens are
**bearer credentials** — redemption never checks the client. The Mac companion exports
them; the relayd client spends them anywhere. While NSP runs with `policy.dylib`
injected, every activation re-dumps the token stores to the unified log, and the
daemon hot-swaps them into its relay pool.

## Requirements for macOS hooks and system integration

**Scope: the `proxy`/`pin`/`direct`/`off` modes only.** The
`unmanaged` mode (SOCKS proxy + Keychain token acquisition) runs with
**SIP and AMFI fully intact** — it never touches
`networkserviceproxy`.

The modes that modify `networkserviceproxy` require
**SIP disabled and AMFI boot-arg
disabled** (`csrutil disable` + `sudo nvram boot-args="amfi_get_out_of_my_way=0x1"`
in recoveryOS):

1. **DYLD_INSERT_LIBRARIES into a platform binary.** `policy.dylib` is
   injected into `networkserviceproxy` — a SIP-protected Apple platform
   binary. With SIP/AMFI on, dyld refuses the insert (restricted
   entitlements + library validation), silently or with an abort. The
   whole system-side feature set — tier forcing, the pf-detection
   stub, token-store capture, FETCHFAIL, geohash override — rides this
   injection.
2. **Invalid (unsigned/ad-hoc) code injection.** The dylib is ad-hoc
   signed; AMFI's library validation rejects ad-hoc code in
   Apple-signed processes. `codesign --force --sign -` is not enough
   with AMFI on.
3. **`defaults import` into NSP's domain.** The goodconfig install
   writes NSP's prefs domain from an unprivileged helper while NSP is
   dead. With the stock sandbox/reference-validation posture the write
   path is denied (the observed EPERM class), and NSP's own
   sandbox denies file writes outright — the whole install flow
   (our payload instead of Apple's) depends on the relaxed checks.

The **client half** (relayd's SOCKS5/MASQUE tunnel, token spending) has
no such requirement and runs on any machine — only the Mac-side system
takeover needs the disabled SIP/AMFI. Consequence: with SIP enabled,
NSP runs unmodified and the relay **divert** cannot be redirected,
pinned, or kept alive; the daemon's system-side modes degrade to
no-ops while the client keeps working.

## Build & run

### Export cached tokens with SIP and AMFI enabled

Run the exporter from this checkout on the subscribed Mac with Python 3.10+.
It uses `SecItemCopyMatching` for the specified Private Relay cache accounts.
`--allow-ui` permits the normal macOS Keychain authorization dialog.

```sh
cargo build
python3 tools/keychain_export.py --list-accounts
python3 tools/keychain_export.py --account CloudFlare --allow-ui
./target/debug/relayd tokens --bundle tokens/keychain-bundle.json
```

Supply a current relay server config. Rerun the helper after updating from a
version that exported a single TLS key per relay. The existing
`python3 tools/fetch_config.py --out config` helper requires Python's
`cryptography` package and writes `config/servers.json`.

```sh
./target/debug/relayd socks --config config/servers.json \
  --keychain --keychain-allow-ui --vendor CloudFlare \
  --keychain-export-interval 300 \
  --listen 127.0.0.1:18083
curl -x socks5h://127.0.0.1:18083 https://example.com/
```

`--keychain` enables recovery for direct and two-hop routes in both `socks`
and `test`. It creates `tokens/keychain-bundle.json` at startup if needed.
Select a chain with `--entry apple --exit cloudflare` or `--entry apple --exit fastly`.
`--h3` selects HTTP/3 to the first relay. Cloudflare and Apple raw-public-key
endpoints use pins, and the Fastly MASQUE endpoints use certificate and hostname
verification.

After a relay CONNECT `401`, `relayd` retires the rejected token and tries
another from that hop's account. If it runs out, it re-exports that account
and retries, preserving the other hop's store. Recovery is limited to four
token attempts per request and one on-demand export per minute per account.
Destination HTTP errors, other CONNECT statuses, and transport failures leave
tokens alone. The running proxy remembers rejected tokens across bundle reloads.

Use `--keychain-account NAME` to select the direct or egress cache account,
and `--keychain-ingress-account NAME` to override the `Apple` ingress account.
Omit `--keychain-allow-ui` for unattended operation after normal Keychain access
has been authorized. Use `--keychain-exporter PATH` when running outside this
checkout. Bundle-only mode still accepts `--bundle` for standalone exports.
The exporter can copy multiple stores with repeatable `--account` and `--merge`
updates individual accounts while preserving the other stores on disk.

The exporter atomically replaces an owner-only bundle and records each batch's
expiration. It excludes batches with at most 60 seconds remaining by default.
macOS also uses the cached tokens, so the relay can reject an unexpired entry.

In one live run, Safari traffic through native Private Relay preceded an Apple
token low-water event. macOS cached 31 new Apple tokens, and the next scheduled
export picked them up. An idle Safari window has no demonstrated refill benefit.
If the cache is empty or stale, browse in Safari with Private Relay active before
retrying.

`--keychain-export-interval 300` copies and loads the cache every five minutes,
including while the proxy has usable tokens. On a two-hop route it reads both
accounts. The timer is off by default and with `0`. A failed scheduled export
leaves the active bundle usable. Use `socks --refresh SECONDS` to set the
separate periodic file reload interval (six hours by default).

Default logs report the route and TLS verification, Keychain account names,
export reasons and errors, usable token counts and expiration, and the hop
responsible for a `401`. Use `-v` on `socks` or `daemon` for each edge's dial
failure. CONNECT authorization values are omitted from debug logs.

### macOS 26.2+: fresh relay tokens land in the iCloud keychain

**Issue.** Starting in macOS 26.2, Apple's mitigation for *Serpent* (the Apple-Intelligence
token-theft attack, [arXiv:2604.15637](https://arxiv.org/abs/2604.15637)) makes
`networkserviceproxy` write **newly created** tokens into the data-protection
(iCloud) keychain under an Apple access group, instead of the login keychain:
`apple` for relay `com.apple.NetworkServiceProxy.ProxyToken` entries,
`com.apple.networkserviceproxy` for `PrivateAccessTokens.LongLivedTokens` /
`.OneTimeTokens` / `.Tokens`. Those entries report
**"Access for this item cannot be edited"** and are unreachable via
`security`/`SecItemCopyMatching` without the matching `keychain-access-groups`
entitlement (`apple`), which AMFI only grants to Apple-signed binaries, so
`tools/keychain_export.py` returns nothing for them. Alternatively, relaxing AMFI
(the `amfi_get_out_of_my_way=0x1` boot-arg plus SIP off) lets a locally signed
helper claim `apple` and modify the iCloud item directly, at the cost of
defeating the point of the no-SIP keychain export. Providers with **no
pre-existing login row** (e.g. `Akamai`) land here; providers whose rows
predate 26.2 (CloudFlare, Fastly, Apple) are still updated in place and stay
exportable.

**Fix.** Kill the daemon first (otherwise it re-provisions the iCloud copy the
moment you delete it), then delete the iCloud entry, pre-seed a permissive login
entry, and let the daemon rewrite it there:

1. Disable **Private Relay** (System Settings → Apple Account → iCloud → Private Relay).
2. Stop the daemon (do this before deleting anything):
   ```sh
   killall networkserviceproxy   # repeat until it stays down
   ```
3. Delete the iCloud copy in **Keychain Access** (iCloud → select "Akamai" → Delete).
4. Pre-seed a permissive login entry:
   ```sh
   security add-generic-password -a "Akamai" -s "com.apple.NetworkServiceProxy.ProxyToken" -w placeholder -A
   ```
5. Re-enable Private Relay and open a page in Safari. Browsing with Private Relay
   active is what actually triggers the token refresh in the keychain, then verify:
   ```sh
   security find-generic-password -a "Akamai" -s "com.apple.NetworkServiceProxy.ProxyToken" -w   # → bplist token
   ```

Verified on macOS 26.3: `Akamai` moved from the iCloud store (16 KB, gated) into
the login keychain (re-issued 21.6 KB, readable, same `NSKeyedArchive` shape
(`pairedTokenAccount` / `saltsArray` / `tokenArray` / `tokenExpirationDate`) as
the other providers), and remains readable after NSP rewrites it.

### Capture live tokens with the macOS hooks

```sh
cargo build --release           # binary: target/release/relayd

# 1) on the subscribed Mac (once per token rotation ~ daily):
#    capture live tokens from NSP memory (~1 min):
sudo tools/fridaenv/bin/python tools/hooks/token_xpc.py &   # arms xpc_data_create hook
#    ...bounce WiFi once, browse Safari a few sites, then Ctrl-C and:
python3 tools/build_bundle.py /tmp/xpchook2.log tokens/bundle.json

# 2) anywhere:
./target/release/relayd tokens                  # inspect bundle
./target/release/relayd test cp.cloudflare.com:443 --vendor CloudFlare --geohash wx4f
./target/release/relayd socks --listen 127.0.0.1:18083 --vendor CloudFlare --geohash wx4f -v
curl -x socks5h://127.0.0.1:18083 https://ipleak.net/json/
```

If the requested vendor has no tokens in the bundle, relayd falls back to the CDN
vendor with the most tokens (logged).

## Daemon mode (the launchd job)

The daemon accepts the same Keychain recovery and route settings in TOML.
Use `unmanaged` to run the proxy alongside the native Private Relay agent.

```toml
config = "config/servers.json"
entry = "apple"
exit = "cloudflare"
keychain_export_interval = 300

[keychain]
enabled = true
allow_ui = true

[policy]
mode = "unmanaged"
```

```sh
cp config.toml.example config.toml   # then edit paths/mode
./target/release/relayd daemon       # config.toml is the single source of truth
```

```toml
# relayd daemon config — the single source of truth for the launchd
# job. Mode changes: edit [policy] mode, the daemon picks it up
# (poll) and restarts NSP.

listen  = "127.0.0.1:18083"
config  = "servers.json"          # Apple's signed edge list
bundle  = "tokens/bundle.json"    # blind-signed relay tokens
vendor  = "CloudFlare"            # CDN vendor for the pool
geohash = "wx4f"

interval = 1800  # goodconfig install period, seconds
refresh  = 21600  # token bundle refresh, seconds (0 = off)

# transport for the SOCKS relay dials:
#   false = h2/TCP  — works on every verified route (default)
#   true  = h3/QUIC — Cloudflare single-hop + Apple→Fastly/CF chains
h3 = false

[policy]
mode  = "direct"   # off | direct | proxy | pin (full table below)
dylib = "tools/policy/policy.dylib"

# Route for the goodconfig config download (optional).
# Empty/absent = through relayd's own SOCKS listener (the relay itself).
# Set a proxy for first-boot bootstrap when the relay isn't up yet:
# [goodconfig]
# proxy = "socks5h://127.0.0.1:1681"
```

`[policy].mode` is live config: edit the file and the daemon applies it
(`POLICY=<mode>` + `POLICY_FETCHFAIL` env in the GUI launchd domain —
the daemon is itself a gui-session launchd job — then restarts
`networkserviceproxy` in the documented order: job disabled → SIGTERM →
import → enable → fresh spawn).

| mode | effect |
| --- | --- |
| `off` | no config install; divert **never** (tier forced FREE); Settings toggle **always OFF**; NSP's own refetch fails |
| `direct` | config fetched **directly** (no proxy route) — the fetch source IP decides the region (CN source → CN-CST config, 0 tier-2 policies → native **Not Supported**); toggle left as is; NSP's own refetch **works** |
| `proxy` | config fetched **through a proxy** route (supported-region source → e.g. US-PST config → **Active**); toggle left as is; NSP's own refetch **fails** (keeps the installed config) |
| `pin` | same install as `proxy`; the divert is **pinned** (remove* paths stubbed) and the Settings toggle **cannot turn it off** (Disabled-report stubbed) |
| `unmanaged` | **NSP is never touched** — no `POLICY` env, no restarts, no config installs, no ensure loop. The SOCKS proxy runs alongside the *native* Private Relay agent (or standalone), pulling tokens straight from the macOS **Keychain** (`[keychain] enabled` — see the Keychain section below). Works with SIP/AMFI **intact**; no goodconfig install |

The `direct` → `proxy` pair is the **region-lock bypass**: flip from
`direct` (Not Supported) to `proxy` and NSP goes Active with the
supported-region config — NSP's own fetch through whatever DNS path you
pin (`mask-api.icloud.com`), no manual toggle needed.
`tools/goodconfig/force_nsp_refetch.sh` forces NSP to re-fetch its
config on demand (delete the stored config while the NSP job is
disabled, then fresh spawn).

**Note on NSP's resolver:** `networkserviceproxy` resolves through
mDNSResponder (dnssd) and **ignores `/etc/hosts`** — pinning must happen
in the DNS the router serves (dnsmasq), e.g.
`address=/mask-api.icloud.com/<sni-proxy-ip>` on the router.

The goodconfig loop (default every 30 min, only in `proxy`/`pin`) fetches Apple's
signed config **through the tunnel itself**, verifies the ECDSA P-256 signature,
counts tier-2 policies, builds the `NSPConfiguration`/`NSPSignatureInfo` archives
(pure-Rust binary-plist writer) and imports them with `defaults` — this is what
makes the system-side Private Relay work in a non-supported region.

**Pin refresh** (`pins_refresh`, default every 6 h, 0 = off, all modes incl.
`unmanaged`): the RPK relay edges have no CA identity — the SPKI pin in
`servers.json` is the *only* authentication anchor — and Apple rotates those
keys. The refresh fetches the signed config through relayd's own listener,
verifies the wrapper signature, and adopts rotated `pin_tls` SPKIs into
`servers.json` plus the live pool (rotations are logged). Without it a rotation
degrades every dial to a TOFU warning (bundle mode) or a hard pin-mismatch
failure (keychain mode). Degenerate responses (region-locked stub configs with
almost no egress entries) are refused, never adopted.

launchd plist (KeepAlive, runs at load):

```xml
<key>ProgramArguments</key>
<array>
    <string>/path/to/private-relay-client/target/release/relayd</string>
    <string>daemon</string>
</array>
```

## Wire format (summary; full detail in RESEARCH.md)

- TCP → TLS 1.3 (RPK; pin or TOFU) → ALPN `h2` → client preface + SETTINGS
  (`ENABLE_CONNECT_PROTOCOL`, window 1 MiB) + connection WINDOW_UPDATE
- HEADERS (hpack, literals): `:method: CONNECT`, `:authority: <origin>:port`,
  `priority: i`, `proxy-authorization: PrivateToken token=<b64url>` (Apple PAT, ingress hop)
  or `PrivacyToken token=<b64url>` (vendor RSABSSA token on vendor egress), optional `sec-ch-geohash: "xxxx"`
- `:status: 200` (+ `proxy-status: <vendor>; next-hop="…"`) → raw bidirectional DATA
- Apple ingress (two-hop `--entry apple`) rides QUIC/h3 with RFC 7250 RPK only;
  CDN edges (Fastly/Cloudflare/Akamai) are single-hop CONNECT.

## Repo layout

```
src/main.rs             CLI: socks / daemon / tokens / test
src/masque.rs           h2/h3 MASQUE dialer (single-hop + chained two-hop)
src/socks.rs            SOCKS5 front-end (CONNECT + UDP ASSOCIATE)
src/config.rs           servers.json (vendor edges + RPK pins)
src/tokens.rs           token bundle format + vendor/store-role mapping
src/daemon.rs           daemon loops: mode watcher (ensure per mode),
                        goodconfig schedule, NSP job lifecycle + liveness
src/goodconfig.rs       config fetch → verify → healthy-check → install
                        (+ direct-mode region-native fetch)
src/payload.rs          NSPConfiguration/NSPSignatureInfo archive builder
src/bplist.rs           binary-plist reader/writer (roundtrip-verified)
src/tls.rs              RPK / CA-pinned TLS configs (shared by dialers)
src/conf.rs             config.toml (serde)
tools/policy/           policy.m → policy.dylib: the DYLD_INSERT dylib
                        (mode takeover, tier force, pf-detection stub,
                        token capture, geohash override, FETCHFAIL)
tools/goodconfig/       config tooling:
  goodconfig.py           reference payload builder (python)
  install_cn_stub.py      native "Not Supported" reproducer
  force_nsp_refetch.sh    force NSP to re-fetch its config on demand
tools/hooks/            frida capture scripts (nspcap, h2cap, h2tls,
                        h3cap5, token_xpc, …) + h3cap.py runner
tools/fetch_config.py   standalone config fetch + verify + parse
tools/build_bundle.py   hook log → vendor-attributed bundle.json
tools/mint_tokens.py    RSABSSA blind + fetchAuthTokens client (works up to the SE wall)
tools/refresh_bundle.py token bundle refresh
tools/csfgeo/           CloudSubscriptionFeatures inspection
tools/probes/           wire PoCs (historic)
tools/probe_fastly_h3.py aioquic CONNECT-variant probe (Fastly h3)
research/               captures, papers (mobihoc25_privacy_promises_unmasked.pdf)
RESEARCH.md             full protocol notes
```

## Notes & limits

- **SIP + AMFI must be disabled on the Mac** for the system-side modes
  (dylib injection into the platform-binary `networkserviceproxy`,
  ad-hoc-signed code in an Apple-signed process, unprivileged
  `defaults` writes into NSP's prefs domain). The **`unmanaged` mode**
  (SOCKS + Keychain tokens) does **not** need this — it runs with
  SIP/AMFI intact. See
  [Requirements](#requirements-for-macos-hooks-and-system-integration).
  The SOCKS5 client itself runs anywhere.
  client itself runs anywhere.
- Tokens rotate ~daily; re-export from the Mac when `relayd tokens` shows stale expiry.
- Geolocation follows the token's issuing region + optional `--geohash` hint.
- Exit-POP assignment: the egress POP does **not** follow the tunnel ingress or the
  client geohash — it comes from the installed config's egress list (a US-PST config
  yields US egress POPs; the CN-CST config carries no relay egress entries at all).
  The **Cloudflare egress** additionally honors the client geohash as a
  *geolocation label* on the assigned exit IP (verified: a Cairo-geolocated
  `104.28.x` CF exit for an Egyptian user) — so the exit IP's *geolocation* can
  match the user's region even though the POP is outside it.
- `networkserviceproxy` resolves via mDNSResponder and ignores `/etc/hosts`;
  DNS pinning must happen in the router's dnsmasq.
- Not affiliated with Apple; requires an existing iCloud+ subscription (token issuance).
- The system-side half (NSP payload, tier forcing, policy) only ever runs on the
  subscribed Mac; the SOCKS5 client itself is platform-independent.
