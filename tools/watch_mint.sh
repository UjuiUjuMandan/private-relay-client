#!/bin/bash
# watch_mint.sh — unattended: wait for the RSABSSA mint cycle to appear in
# mint_events.log (policyblock capture), assemble a fresh bundle, and test it
# with relayd. Runs up to 2 hours, logs to tools/watch_mint.log.
cd /Users/v/git/private-relay-client
LOG=tools/watch_mint.log
log() { echo "$(date '+%F %T') $*" >> "$LOG"; }
log "=== watcher start ==="
NSP_LOG_CHECK() {
  /usr/bin/log show --last 3m --style compact \
    --predicate 'process == "networkserviceproxy"' 2>/dev/null |
    grep -iE "Token fetch successful for \"(Fastly|CloudFlare|Akamai)\"|tokens added" |
    tail -4
}

for i in $(seq 1 360); do
  sleep 60
  if ! pgrep -x networkserviceproxy >/dev/null; then
    log "t+${i}m NSP not running — waiting (launchd will respawn)"
    continue
  fi
  REQ=$(grep -cE "^REQ" tokens/mint_events.log 2>/dev/null || echo 0)
  SIG=$(grep -cE "^SIG" tokens/mint_events.log 2>/dev/null || echo 0)
  if [ "$REQ" -gt 0 ] && [ "$SIG" -gt 0 ]; then
    log "t+${i}m mint captured: REQ=$REQ SIG=$SIG — assembling"
    python3 tools/build_mint_bundle.py tokens/mint_events.log tokens/bundle_mint.json >> "$LOG" 2>&1
    if [ -s tokens/bundle_mint.json ]; then
      log "bundle assembled — relayd test with FRESH tokens:"
      ./relayd test example.com:443 --config config-home/servers.json \
        --bundle tokens/bundle_mint.json --vendor Fastly --geohash wx4f >> "$LOG" 2>&1
      log "relayd test exit: $?"
      ./relayd test example.com:443 --config config-home/servers.json \
        --bundle tokens/bundle_mint.json --vendor CloudFlare --geohash wx4f >> "$LOG" 2>&1
      log "relayd CF test exit: $?"
    else
      log "bundle assembly failed (see output above) — mint_events kept for analysis"
    fi
    log "=== watcher done ==="
    exit 0
  fi
  # log occasional fetch activity for diagnosis
  NSP_LOG_CHECK >> "$LOG" 2>/dev/null
done
log "=== watcher timeout (6h) — no complete mint captured ==="
