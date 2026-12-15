#!/bin/sh
# Captures the TLS clients this machine has (scripts/capture-tls-clients.sh)
# and merges them into internal/tlsprobe/data/clients.json, keeping the
# profiles of clients it doesn't have. The weekly workflow
# (.github/workflows/update-tls-clients.yml) does the same on Linux, macOS,
# and Windows; this is for a local refresh. Run from the repository root.
set -eu
tmp="$(mktemp -d)"
trap 'rm -rf "$tmp"' EXIT
./scripts/capture-tls-clients.sh "$tmp"
go run ./scripts/tlsclients merge -into internal/tlsprobe/data/clients.json "$tmp"
go test ./internal/tlsprobe/ ./checks/tls/ >/dev/null
echo "updated internal/tlsprobe/data/clients.json"
