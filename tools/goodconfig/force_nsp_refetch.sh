#!/bin/zsh
# force_nsp_refetch.sh — make NSP re-fetch its config RIGHT NOW through
# whatever path the current DNS/hosts plumbing provides.
#
# Sequence (the only ordering that works):
#   1. disable the NSP launchd job   — no launchd auto-respawn mid-flight
#   2. SIGTERM NSP                   — its exit-flush lands FIRST
#   3. delete NSPConfiguration       — LAST write to the domain; a spawn
#                                      with no config MUST fetch
#   4. enable + kickstart            — fresh spawn: no config → fetch
#
# The relayd daemon must be stopped first (its ensure cycle reinstalls
# configs and races this script). Re-start it afterwards if it was running.
#
# Usage: sudo tools/goodconfig/force_nsp_refetch.sh

set -u
JOB="gui/501/com.apple.networkserviceproxy"
DOMAIN="com.apple.networkserviceproxy"
KEY="NSPConfiguration"

RELAYD_PID=$(pgrep -f "target/release/relayd" | head -1)
if [ -n "$RELAYD_PID" ]; then
    echo "stopping relayd (pid $RELAYD_PID) to avoid ensure-cycle races"
    kill "$RELAYD_PID"; sleep 2
fi

echo "1. disabling $JOB"
launchctl disable "$JOB"

echo "2. SIGTERM NSP (exit-flush lands)"
pkill -x networkserviceproxy
sleep 3

echo "3. deleting $DOMAIN $KEY from the defaults domain"
defaults delete "$DOMAIN" "$KEY" 2>/dev/null
leftover=$(defaults export "$DOMAIN" - 2>/dev/null | grep -c "$KEY" || true)
if [ "$leftover" != "0" ]; then
    echo "   WARN: key still present after delete"
fi

echo "4. enabling + kickstarting $JOB (fresh spawn → forced fetch)"
launchctl enable "$JOB"
launchctl kickstart "$JOB"

echo "waiting for the fetch..."
sleep 12

echo "---- result ----"
/usr/bin/log show --last 30s --style compact --debug \
    --predicate 'process == "networkserviceproxy"' 2>/dev/null \
    | grep -aE "service status|Sending request|Received error|Fetching new|Configuration" \
    | grep -av "pb-cap" | tail -10 | cut -c1-170

# if relayd was running, bring it back (it applies the configured mode)
if [ -n "$RELAYD_PID" ]; then
    echo "restarting relayd (launchd KeepAlive)"
    launchctl kickstart -k gui/501/relayd 2>/dev/null || true
fi
echo "done"
