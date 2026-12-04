#!/bin/sh
# Refreshes the TLS registries embedded in internal/tlsprobe: IANA's cipher
# suite, supported group, and signature scheme registries, and Mozilla's
# server-side TLS guidelines. The files are kept as published, so unchanged
# data leaves them as they are. Each is validated before it replaces the
# embedded copy. Run from the repository root.
set -eu
dir="internal/tlsprobe/data"
tmp="$(mktemp -d)"
trap 'rm -rf "$tmp"' EXIT
fetch() {
	curl -fsSL --max-time 120 -A "yawast-data-update" "$1" -o "$tmp/$2"
}
fetch https://www.iana.org/assignments/tls-parameters/tls-parameters-4.csv cipher-suites.csv
fetch https://www.iana.org/assignments/tls-parameters/tls-parameters-8.csv groups.csv
fetch https://www.iana.org/assignments/tls-parameters/tls-signaturescheme.csv signature-schemes.csv
fetch https://ssl-config.mozilla.org/guidelines/latest.json mozilla-guidelines.json
# Sanity checks before anything is replaced: the registries must still name
# entries the prober depends on, and the guidelines must still define the
# profiles it reports.
grep -q '"0x13,0x01",TLS_AES_128_GCM_SHA256' "$tmp/cipher-suites.csv"
grep -q '^29,x25519' "$tmp/groups.csv"
grep -q '^0x0804,rsa_pss_rsae_sha256' "$tmp/signature-schemes.csv"
grep -q '"intermediate"' "$tmp/mozilla-guidelines.json"
cp "$tmp"/*.csv "$tmp/mozilla-guidelines.json" "$dir/"
go test ./internal/tlsprobe/... ./checks/tls/ >/dev/null
echo "updated $dir"
