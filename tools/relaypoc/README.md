# relaypoc — Apple RelayHop API PoC

Swift tool using the **public** Network.framework relay API
(`ProxyConfiguration.RelayHop` — the same stack Safari/Mail use for iCloud
Private Relay). If Apple's own stack accepts our hop URLs + token headers,
this becomes a working client without implementing MASQUE wire formats.

```bash
swiftc -O relaypoc.swift -o relaypoc
codesign -f -s - --entitlements ent.plist relaypoc   # requires amfi off
HOPS=chain FMT=1 TOKEN=<b64url> KID=<b64url> ./relaypoc
```

Env:
- `HOPS`: `ingress` (mask.icloud.com) | `egress` (apple-relay.fastly-edge.com) |
  `cp4` (cp4.cloudflare.com) | `chain` (ingress+fastly) | `chainCF` (ingress+CF carry)
- `FMT`: 0 = no auth header; 1 = `PrivateToken token="…", key-id="…"` (b64url);
  2 = `Preshared <b64url>`; 3 = raw token; 4 = `PrivateToken token="…"`
- `TOKEN`/`KID`: NSPToken blob + its keyID, b64url (decode via tokens/extract.sh output)

Current state: all variants reach `preparing → waiting(EINVAL)` — NW rejects the
config before any network I/O (cause TBD: entitlements honored only under
`amfi_get_out_of_my_way`, RelayHop semantics, or privacy-context restrictions).
