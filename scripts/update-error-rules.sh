#!/bin/sh
# Refreshes the embedded error-message signatures from
# augustd/burp-suite-error-message-checks and validates them (every rule must
# compile). Run from the repository root.
set -eu
url="https://raw.githubusercontent.com/augustd/burp-suite-error-message-checks/master/src/main/resources/burp/match-rules.tab"
dest="internal/errmsg/match-rules.tab"
tmp="$(mktemp)"
trap 'rm -f "$tmp"' EXIT
curl -fsSL --max-time 30 "$url" -o "$tmp"
cp "$tmp" "$dest"
go test ./internal/errmsg/ >/dev/null
echo "updated $dest"
