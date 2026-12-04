#!/bin/bash
# policyblock takeover mode switch. Read the wanted mode from
# tools/policyblock/mode:
#   off   → ENV 1 (block takeover; default)
#   allow → ENV 2 (capture-only, takeover works)
#   pin   → ENV 3 (takeover works AND cannot be turned off)
# Applies launchctl env vars in the GUI domain and restarts NSP so the
# new mode takes effect immediately (the env is only read at spawn).
D=/Users/v/git/private-relay-client/tools/policyblock
MODE=$(cat "$D/mode" 2>/dev/null || echo off)
# Single env var. Set it INSIDE the GUI domain by kicking the
# local.pb.envset agent (launchctl setenv from an SSH shell lands in
# the wrong launchd). env.sh re-reads the mode file when run there.
echo "$MODE" > "$D/mode"
/bin/launchctl kickstart "gui/$(id -u)/local.pb.envset" 2>/dev/null
sleep 1
# restart NSP so the mode applies now (skip if we're inside the NSP
# spawn path — envset LaunchAgent runs at boot when NSP isn't running)
if pgrep -x networkserviceproxy >/dev/null; then
  pkill -x networkserviceproxy 2>/dev/null
  sleep 2
  /bin/launchctl kickstart "gui/$(id -u)/com.apple.networkserviceproxy" 2>/dev/null
fi
echo "policyblock mode=$MODE applied"
