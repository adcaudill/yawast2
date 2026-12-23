#!/bin/sh
# Brings the embedded software version data (internal/versions/software.json)
# up to date from the sources in internal/versions/sources.yaml, and tests
# it. Run from the repository root.
set -eu
go run ./scripts/softwareversions
go test ./internal/versions/ ./scripts/softwareversions/ >/dev/null
echo "updated internal/versions/software.json"
