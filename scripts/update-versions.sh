#!/bin/sh
# Refreshes the embedded current-version data from adcaudill/current_versions
# and validates it. Run from the repository root.
set -eu
url="https://raw.githubusercontent.com/adcaudill/current_versions/main/current_versions.json"
dest="internal/versions/current_versions.json"
tmp="$(mktemp)"
trap 'rm -f "$tmp"' EXIT
curl -fsSL --max-time 30 "$url" -o "$tmp"
cp "$tmp" "$dest"
go test ./internal/versions/ >/dev/null
echo "updated $dest"
