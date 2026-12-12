#!/bin/sh
# Refreshes the embedded list of JWT HMAC secrets from wallarm/jwt-secrets
# (about 100,000 secrets found in public code and documentation). Line
# endings are normalized, blank lines and repeats dropped (upstream order
# kept), and the result gzipped without a timestamp, so unchanged data
# leaves the file as is. Run from the repository root.
set -eu
base="https://raw.githubusercontent.com/wallarm/jwt-secrets/master"
dest="checks/web/jwt-secrets-wallarm.txt.gz"
tmp="$(mktemp)"
trap 'rm -f "$tmp"' EXIT
curl -fsSL --max-time 120 -A "yawast-data-update" "$base/jwt.secrets.list" -o "$tmp"
tr -d '\r' < "$tmp" | awk 'length($0) > 0 && !seen[$0]++' | gzip -9 -n > "$dest"
n="$(gzip -dc "$dest" | wc -l | tr -d ' ')"
if [ "$n" -lt 50000 ]; then
	echo "only $n secrets: refusing a truncated list" >&2
	exit 1
fi
curl -fsSL --max-time 60 -A "yawast-data-update" "$base/LICENSE" -o checks/web/jwt-secrets-wallarm.LICENSE
go test ./checks/web/ -run JWT >/dev/null
echo "updated $dest ($n secrets)"
