#!/bin/sh
# Refreshes the embedded error-message signatures from
# augustd/burp-suite-error-message-checks and validates them (every rule must
# compile). The file is upstream's as published: yawast's changes are kept
# out of it (overrides in internal/errmsg/errmsg.go, and its own rules in
# match-rules.local.tab), and the test fails if upstream changed a pattern an
# override is for. Run from the repository root.
set -eu
url="https://raw.githubusercontent.com/augustd/burp-suite-error-message-checks/master/src/main/resources/burp/match-rules.tab"
dest="internal/errmsg/match-rules.tab"
tmp="$(mktemp)"
trap 'rm -f "$tmp"' EXIT
curl -fsSL --max-time 30 "$url" -o "$tmp"
cp "$tmp" "$dest"
go test ./internal/errmsg/ >/dev/null
echo "updated $dest"
