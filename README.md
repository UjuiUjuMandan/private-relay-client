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

## Status

| Piece | State |
| --- | --- |
| Config fetch/verify/parse (keyed, `X-Mask-User-Tier`) | ✅ `tools/fetch_config.py` |
| RFC 7250 raw-public-key TLS pinning (h3 + vendored-rustls mimicry) | ✅ verified live |
| **CONNECT wire format** (h2/h3 + token header + `sec-ch-geohash`) | ✅ captured verbatim from Apple's own client |
| **End-to-end tunnel** (CONNECT → real TLS 1.3 → HTTP through relay) | ✅ proven daily (Fastly/Cloudflare/Akamai edges) |
| Token bundle export from Mac (companion) | ✅ `tools/hooks/token_xpc.py` (xpc_data_create hook) → `tokens/bundle.json` |
| **Rust client: SOCKS5 + MASQUE** | ✅ working (`relayd`) |
| Single-launchd daemon (`relayd daemon`) | ✅ SOCKS5 + policyblock watcher + periodic goodconfig install |
| Known-good config installer (pure Rust: fetch → ECDSA verify → bplist build → `defaults` import) | ✅ `src/goodconfig.rs` + `src/payload.rs` |
| Binary-plist reader/writer | ✅ `src/bplist.rs` (validated against live NSP exports) |
| Self-minting tokens off Apple hardware | ❌ **impossible** — issuance is gated on Secure Enclave attestation (mTLS client cert `PrivacyProxy-*-ucrt` for the TOKEN path; SE-signed BAA block for the BAA path). See RESEARCH.md §11. |

## Architecture

```
subscribed Mac (token capture, one-off)         this machine
┌──────────────────────────┐                    ┌──────────────────────────────────────┐
│ networkserviceproxy      │  tokens/bundle.json│ relayd daemon  (one launchd job)     │
│  → DP/file Keychain      │ ────────────────▶  │  ├─ SOCKS5 :18083 → MASQUE CONNECT   │
│    (com.apple.           │  (tokens + BAA)    │  ├─ policy watcher: config.toml      │
│     networkserviceproxy) │                    │  │   [policy].mode → POLICY env →    │
└──────────────────────────┘                    │  │   NSP restart                     │
      + policyblock.dylib (injected)            │  └─ goodconfig loop: fetch → verify  │
         dumps token stores to the unified log  │      → build → install payload       │
                                                 └──────────────────────────────────────┘
```

Token flow: Apple issues tokens to the subscribed Mac (Secure Enclave-gated). Tokens are
**bearer credentials** — redemption never checks the client. The Mac companion exports
them; the relayd client spends them anywhere. While NSP runs with `policyblock.dylib`
injected, every activation re-dumps the token stores to the unified log, and the
daemon hot-swaps them into its relay pool.

## Build & run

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

[policy]
mode  = "pin"      # off | allow | pin
dylib = "tools/policyblock/policyblock.dylib"

# Route for the goodconfig config download (optional).
# Empty/absent = through relayd's own SOCKS listener (the relay itself).
# Set a proxy for first-boot bootstrap when the relay isn't up yet:
# [goodconfig]
# proxy = "socks5h://127.0.0.1:1681"
```

`[policy].mode` is live config: edit the file and the daemon applies it
(`POLICY=<mode>` env in the GUI launchd domain — the daemon is itself a
gui-session launchd job — then restarts `networkserviceproxy`).

| mode | effect |
| --- | --- |
| `off` | block NSP takeover; any toggle-on flips straight back off (tier forced FREE) |
| `allow` | capture-only; the system toggle works both ways |
| `pin` | takeover pinned: the Settings toggle cannot turn it off (tier forced SUBSCRIBER) |

The goodconfig loop (default every 30 min, only in `allow`/`pin`) fetches Apple's
signed config **through the tunnel itself**, verifies the ECDSA P-256 signature,
counts tier-2 policies, builds the `NSPConfiguration`/`NSPSignatureInfo` archives
(pure-Rust binary-plist writer) and imports them with `defaults` — this is what
makes the system-side Private Relay work in a non-supported region.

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
src/tokens.rs           token bundle format + vendor fallback
src/daemon.rs           daemon loops: policy watcher + goodconfig schedule
src/goodconfig.rs       config fetch → verify → healthy-check → install
src/payload.rs          NSPConfiguration/NSPSignatureInfo archive builder
src/bplist.rs           binary-plist reader/writer (roundtrip-verified)
src/conf.rs             config.toml (serde)
tools/fetch_config.py   standalone config fetch + verify + parse
tools/hooks/token_xpc.py Mac in-memory token capture (xpc_data_create hook)
tools/build_bundle.py   hook log → vendor-attributed bundle.json
tools/mint_tokens.py    RSABSSA blind + fetchAuthTokens client (works up to the SE wall)
tools/policyblock/      DYLD_INSERT dylib: env1/2/3 takeover control for NSP
tools/probes/           wire PoCs (historic)
research/               captures, papers (mobihoc25_privacy_promises_unmasked.pdf)
RESEARCH.md             full protocol notes
internal/login/         Go RSABSSA core (RFC 9474) — still used by mint tooling
```

## Notes & limits

- Tokens rotate ~daily; re-export from the Mac when `relayd tokens` shows stale expiry.
- Geolocation follows the token's issuing region + optional `--geohash` hint.
- Not affiliated with Apple; requires an existing iCloud+ subscription (token issuance).
- The system-side half (NSP payload, tier forcing, policyblock) only ever runs on the
  subscribed Mac; the SOCKS5 client itself is platform-independent.
