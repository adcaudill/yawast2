#!/bin/sh
# Refreshes the embedded Mozilla root store from the CCADB report of
# Mozilla's included CA certificates, and validates it. The conversion is
# deterministic, so unchanged data leaves the file as is. Run from the
# repository root.
set -eu
url="https://ccadb.my.salesforce-sites.com/mozilla/IncludedCACertificateReportPEMCSV"
dest="internal/truststore/roots.json"
tmp="$(mktemp)"
trap 'rm -f "$tmp"' EXIT
curl -fsSL --max-time 120 -A "yawast-data-update" "$url" -o "$tmp"
go run ./internal/truststore/gen "$tmp" "$dest"
go test ./internal/truststore/ >/dev/null
echo "updated $dest"
