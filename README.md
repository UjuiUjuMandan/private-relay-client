# private-relay-client

Unofficial **iCloud Private Relay** client (MASQUE) — the iPR sibling of
[`usque`](https://github.com/Diniboy1123/usque) (Cloudflare WARP) and
[`firefox-vpn-client`](https://github.com/UjuiUjuMandan/firefox-vpn-client) (Firefox VPN).

Complements [`PrivateRelayFix`](https://github.com/tdrkDev/PrivateRelayFix),
which fixes the Private Relay geolocation block on the *system* side — this
project instead builds a client-side relay (no system takeover), and its token
pipeline leans on PrivateRelayFix's defaults snapshot for config coherence.

A Go CLI that tunnels TCP (and UDP-over-TCP) through Apple's Private Relay edges using
MASQUE-style HTTP/2 CONNECT, authenticated with **bearer tokens exported from a
subscribed Mac**. No macOS needed at runtime; any OS with a recent Go toolchain builds it.

```
apps → SOCKS5 (:1080) → h2 CONNECT (PrivateToken/PrivacyToken) → relay edge → origin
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
| RFC 7250 raw-public-key TLS pinning (h3) | ✅ verified live |
| **h2 wire format** (CONNECT + `priority: i` + token header + `sec-ch-geohash`) | ✅ captured verbatim from Apple's own client |
| **End-to-end tunnel** (h2 CONNECT → real TLS 1.3 → HTTP through relay) | ✅ proven (`tools/probes/h2tunnel_full.py`) |
| Token bundle export from Mac (companion) | ✅ `tools/hooks/token_xpc.py` (xpc_data_create hook) → `tokens/bundle.json` |
| Go client: SOCKS5 + h2 MASQUE | ✅ working (`relayd`) |
| **Live end-to-end test of Go client** | ✅ **2026-11-30: example.com:443 tunneled via Fastly edge, inner TLS 1.3 + HTTP 200 through relay** |
| Self-minting tokens off Apple hardware | ❌ **impossible** — issuance is gated on Secure Enclave attestation (mTLS client cert `PrivacyProxy-*-ucrt` for the TOKEN path; SE-signed BAA block for the BAA path). See RESEARCH.md §11. |

## Architecture

```
Mac (companion, one-off)                    Any OS (this repo)
┌─────────────────────────┐                ┌──────────────────────────────┐
│ networkserviceproxy     │  bundle.json   │ relayd socks -l :1080        │
│  → DP/file Keychain     │ ───────────▶   │   ├─ SOCKS5 (txthinking)     │
│    (com.apple.          │  (tokens +     │   ├─ masque.Dial (h2 CONNECT)│
│     networkserviceproxy)│   BAA cert)    │   └─ vendors: Fastly/CF/…    │
└─────────────────────────┘                └──────────────────────────────┘
```

Token flow: Apple issues tokens to the subscribed Mac (Secure Enclave-gated). Tokens are
**bearer credentials** — redemption never checks the client. The Mac companion exports
them; the relayd client spends them anywhere.

## Build & run

```sh
go build -o relayd .            # GOPROXY=https://goproxy.cn,direct if behind GFW

# 1) on the subscribed Mac (once per token rotation ~ daily):
#    capture live tokens from NSP memory (~1 min):
sudo tools/fridaenv/bin/python tools/hooks/token_xpc.py &   # arms xpc_data_create hook
#    ...bounce WiFi once, browse Safari a few sites, then Ctrl-C and:
python3 tools/build_bundle.py /tmp/xpchook2.log tokens/bundle.json

# 2) anywhere:
./relayd tokens                          # inspect bundle
./relayd test example.com:443 --vendor Fastly --geohash wx4f    # proven combo
./relayd socks -l 127.0.0.1:1080 --vendor Fastly --geohash wx4f -v
curl -x socks5h://127.0.0.1:1080 https://ipleak.net/json/
```

Flags: `--config` (servers.json from `tools/fetch_config.py`), `--bundle` (token bundle),
`--vendor` (Fastly | CloudFlare | Akamai), `--geohash` (4-char, e.g. `wx4f`),
`--scheme` (force `PrivateToken`|`PrivacyToken`; default auto: PAT→PrivateToken, RSABSSA→PrivacyToken).

## Wire format (summary; full detail in RESEARCH.md)

- TCP → TLS 1.3 (RPK; pin or TOFU) → ALPN `h2` → client preface + SETTINGS
  (`ENABLE_CONNECT_PROTOCOL`, window 1 MiB) + connection WINDOW_UPDATE
- HEADERS (hpack, literals): `:method: CONNECT`, `:authority: <origin>:port`,
  `priority: i`, `proxy-authorization: PrivateToken token=<b64url>` (Apple PAT, ingress hop)
  or `PrivacyToken token=<b64url>` (vendor RSABSSA token on vendor egress), optional `sec-ch-geohash: "xxxx"`
- `:status: 200` (+ `proxy-status: <vendor>; next-hop="…"`) → raw bidirectional DATA

## Repo layout

```
main.go                 CLI (cobra): socks / tokens / test
internal/masque/        h2 MASQUE dialer (RFC 7540 framing + hpack)
internal/config/        servers.json (vendor edges + RPK pins + blind-sig keys)
internal/tokens/        token bundle format
tools/fetch_config.py   config fetch + verify + parse
tools/hooks/token_xpc.py Mac in-memory token capture (xpc_data_create hook)
tools/build_bundle.py    hook log → vendor-attributed bundle.json
tools/mint_tokens.py    RSABSSA blind + fetchAuthTokens client (works up to the SE wall)
tools/probes/           all wire PoCs (h2tunnel_full.py = end-to-end proof)
research/               captures, papers (mobihoc25_privacy_promises_unmasked.pdf)
RESEARCH.md             full protocol notes §1–11
```

## Notes & limits

- Tokens rotate ~daily; re-export from the Mac when `relayd tokens` shows stale expiry.
- h3/QUIC ingress (RFC 7250 RPK) is decoded but not implemented; the h2 TCP path is
  the one Apple itself falls back to and is fully supported here.
- Geolocation follows the token's issuing region + optional `--geohash` hint.
- Not affiliated with Apple; requires an existing iCloud+ subscription (token issuance).
