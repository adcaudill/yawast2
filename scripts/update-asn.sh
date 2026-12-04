#!/bin/sh
# Refreshes the embedded IP-to-ASN table from iptoasn.com and validates it.
# The upstream file (~11 MB) is converted to a compact lookup format (~3 MB);
# the conversion is deterministic, so unchanged data leaves the file as is.
# Run from the repository root.
set -eu
url="https://iptoasn.com/data/ip2asn-combined.tsv.gz"
dest="internal/asn/asn.bin.gz"
tmp="$(mktemp)"
trap 'rm -f "$tmp"' EXIT
curl -fsSL --max-time 120 -A "yawast-data-update" "$url" -o "$tmp"
go run ./internal/asn/gen "$tmp" "$dest"
go test ./internal/asn/ >/dev/null
echo "updated $dest"
