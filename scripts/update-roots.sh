#!/bin/sh
# Refreshes the embedded root stores from the CCADB, and validates them:
# Mozilla's (the report of its included CA certificates, with distrust
# dates), and Apple's, Google Chrome's, and Microsoft's (the report of every
# root's status in each program, and the CCADB's certificate reports, one
# per NotBeforeYear, for their PEMs); and Android's (AOSP's Conscrypt
# module, which updates the store on Android 14 and later) and Java's (the
# cacerts of the current Temurin LTS JDK, through Docker or a local
# keytool), from the stores themselves. The conversions are deterministic, so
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

fetch "https://android.googlesource.com/platform/external/conscrypt/+archive/refs/heads/main/apex/ca-certificates/files.tar.gz" "$tmp/android.tar.gz"
mkdir "$tmp/android"
tar -xzf "$tmp/android.tar.gz" -C "$tmp/android"

# Java: the JDK's own store, not a distribution's (Debian's JDKs use the
# system's roots). JDK names the image; JAVA_HOME's keytool otherwise.
jdk="${JDK:-eclipse-temurin:25-jdk}"
if command -v docker >/dev/null 2>&1; then
	docker run --rm "$jdk" sh -c 'keytool -list -rfc -cacerts -storepass changeit' > "$tmp/java.pem"
else
	"${JAVA_HOME:?no docker, and no JAVA_HOME}/bin/keytool" -list -rfc -cacerts -storepass changeit > "$tmp/java.pem"
fi

go run ./internal/truststore/genplatforms -android "$tmp/android" -java "$tmp/java.pem" \
	"$tmp/roots.csv" internal/truststore/platforms.json.gz "$tmp"/pems-*.csv

go test ./internal/truststore/ >/dev/null
echo "updated internal/truststore/roots.json and platforms.json.gz"
