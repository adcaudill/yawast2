#!/bin/sh
# Refreshes the embedded list of JWT HMAC secrets from wallarm/jwt-secrets
# (about 100,000 secrets found in public code and documentation). Line
# endings are normalized, blank lines and repeats dropped (upstream order
# kept), and the result gzipped. The file is replaced only when the list
# changed: gzip's bytes differ between implementations (macOS's and GNU's),
# so the compressed files can't be compared. Run from the repository root.
set -eu
base="https://raw.githubusercontent.com/wallarm/jwt-secrets/master"
dest="checks/web/jwt-secrets-wallarm.txt.gz"
tmp="$(mktemp)"
list="$(mktemp)"
trap 'rm -f "$tmp" "$list"' EXIT
curl -fsSL --max-time 120 -A "yawast-data-update" "$base/jwt.secrets.list" -o "$tmp"
tr -d '\r' < "$tmp" | awk 'length($0) > 0 && !seen[$0]++' > "$list"
n="$(wc -l < "$list" | tr -d ' ')"
if [ "$n" -lt 50000 ]; then
	echo "only $n secrets: refusing a truncated list" >&2
	exit 1
fi
if [ -f "$dest" ] && gzip -dc "$dest" | cmp -s - "$list"; then
	echo "$dest unchanged ($n secrets)"
	exit 0
fi
gzip -9 -n < "$list" > "$dest"
curl -fsSL --max-time 60 -A "yawast-data-update" "$base/LICENSE" -o checks/web/jwt-secrets-wallarm.LICENSE
go test ./checks/web/ -run JWT >/dev/null
echo "updated $dest ($n secrets)"
