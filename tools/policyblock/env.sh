#!/bin/bash
# policyblock takeover mode: read the wanted mode from
# /Users/v/git/private-relay-client/tools/policyblock/mode
#   off   → ENV 1 (block takeover; default)
#   allow → ENV 2 (capture-only, takeover works)
#   pin   → ENV 3 (takeover works AND cannot be turned off)
D=/Users/v/git/private-relay-client/tools/policyblock
DY="$D/policyblock.dylib"
MODE=$(cat "$D/mode" 2>/dev/null || echo off)
case "$MODE" in
  pin)
    /bin/launchctl setenv DYLD_INSERT_LIBRARIES "$DY"
    /bin/launchctl setenv POLICYBLOCK_ALLOW_TAKEOVER 1
    /bin/launchctl setenv POLICYBLOCK_PIN_TAKEOVER 1
    ;;
  allow)
    /bin/launchctl setenv DYLD_INSERT_LIBRARIES "$DY"
    /bin/launchctl setenv POLICYBLOCK_ALLOW_TAKEOVER 1
    /bin/launchctl unsetenv POLICYBLOCK_PIN_TAKEOVER
    ;;
  *)
    /bin/launchctl setenv DYLD_INSERT_LIBRARIES "$DY"
    /bin/launchctl unsetenv POLICYBLOCK_ALLOW_TAKEOVER
    /bin/launchctl unsetenv POLICYBLOCK_PIN_TAKEOVER
    ;;
esac
