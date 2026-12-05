#!/bin/sh
# Regenerates the site's data from the code (docs/_data/checks.json and
# rules.json, from `yawast checks list --json` and `yawast rules list --json`)
# and its changelog page (docs/changelog.md, from CHANGELOG.md). CI fails if
# they are out of date.
set -eu
cd "$(dirname "$0")/.."
bin="$(mktemp -d)/yawast"
go build -o "$bin" ./cmd/yawast
"$bin" checks list --json > docs/_data/checks.json
"$bin" rules list --json > docs/_data/rules.json
{
	printf -- '---\nlayout: doc\ntitle: Changelog\npermalink: /changelog/\ndescription: What changed in each version of yawast.\n---\n\n'
	printf '<!-- Generated from CHANGELOG.md by scripts/update-site-data.sh; edit that instead. -->\n\n'
	# Drop the file's own heading and intro: the page has its own.
	sed -n '/^## /,$p' CHANGELOG.md
} > docs/changelog.md
# The latest release: the first dated version heading ("## 0.14.0 - 2026-12-05").
awk '/^## [0-9]+\.[0-9]+\.[0-9]+ - [0-9]{4}-[0-9]{2}-[0-9]{2}/ {
	printf "# Generated from CHANGELOG.md by scripts/update-site-data.sh.\nversion: \"%s\"\ndate: \"%s\"\n", $2, $4; exit
}' CHANGELOG.md > docs/_data/release.yml
go run ./scripts/reportschema    # docs/schema/report.json
go run ./scripts/rulepages       # docs/rules/<rule-id>.md
rm -rf "$(dirname "$bin")"
