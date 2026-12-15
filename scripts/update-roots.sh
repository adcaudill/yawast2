#!/bin/sh
# Refreshes the embedded root stores from the CCADB, and validates them:
# Mozilla's (the report of its included CA certificates, with distrust
# dates), and Apple's, Google Chrome's, and Microsoft's (the report of every
# root's status in each program, and the CCADB's certificate reports, one
# per NotBeforeYear, for their PEMs). The conversions are deterministic, so
# unchanged data leaves the files as they are. Run from the repository root.
set -eu
tmp="$(mktemp -d)"
trap 'rm -rf "$tmp"' EXIT
fetch() {
	curl -fsSL --max-time 300 -A "yawast-data-update" "$1" -o "$2"
}
ccadb="https://ccadb.my.salesforce-sites.com"
fetch "$ccadb/mozilla/IncludedCACertificateReportPEMCSV" "$tmp/mozilla.csv"
go run ./internal/truststore/gen "$tmp/mozilla.csv" internal/truststore/roots.json

fetch "$ccadb/ccadb/AllIncludedRootCertsCSV" "$tmp/roots.csv"
year=1990
this=$(date -u +%Y)
while [ "$year" -le "$this" ]; do
	fetch "$ccadb/ccadb/AllCertificatePEMsCSVFormat?NotBeforeYear=$year" "$tmp/pems-$year.csv"
	year=$((year + 1))
done
go run ./internal/truststore/genplatforms "$tmp/roots.csv" internal/truststore/platforms.json.gz "$tmp"/pems-*.csv

go test ./internal/truststore/ >/dev/null
echo "updated internal/truststore/roots.json and platforms.json.gz"
