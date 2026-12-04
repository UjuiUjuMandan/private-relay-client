#!/bin/bash
# Runs INSIDE the GUI domain (via local.pb.envset LaunchAgent).
# Reads the mode file and sets the env vars in THIS domain's launchd —
# the one that owns networkserviceproxy.
D=/Users/v/git/private-relay-client/tools/policyblock
MODE=$(cat "$D/mode" 2>/dev/null || echo off)
/bin/launchctl setenv DYLD_INSERT_LIBRARIES "$D/policyblock.dylib"
case "$MODE" in
  allow|pin) /bin/launchctl setenv POLICY "$MODE" ;;
  *)         /bin/launchctl unsetenv POLICY ;;
esac
echo "$(date '+%H:%M:%S') envset-gui: mode=$MODE applied"
