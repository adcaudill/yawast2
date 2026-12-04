#!/bin/sh
# Refreshes the embedded Retire.js repository and validates it. Run from the
# repository root.
set -eu
url="https://raw.githubusercontent.com/RetireJS/retire.js/master/repository/jsrepository-v5.json"
dest="internal/retire/jsrepository.json"
tmp="$(mktemp)"
trap 'rm -f "$tmp"' EXIT
curl -fsSL --max-time 60 "$url" -o "$tmp"
cp "$tmp" "$dest"
go test ./internal/retire/ >/dev/null
echo "updated $dest"
