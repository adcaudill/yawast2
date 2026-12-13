#!/bin/sh
# Runs golangci-lint at the version CI runs (.golangci-version): the one
# installed if it's that version, else that version built with go run
# (cached after the first time). A newer linter flags what an older one
# doesn't, so lint passing locally means it passes in CI.
set -e
cd "$(dirname "$0")/.."
want=$(cat .golangci-version)
if command -v golangci-lint >/dev/null 2>&1 &&
	[ "$(golangci-lint version --short 2>/dev/null)" = "${want#v}" ]; then
	exec golangci-lint run "$@"
fi
echo "golangci-lint ${want} isn't installed; running it with go run" >&2
exec go run "github.com/golangci/golangci-lint/v2/cmd/golangci-lint@${want}" run "$@"
