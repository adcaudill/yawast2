#!/bin/sh
# Prints the CHANGELOG.md section for a version (without its heading), for
# the release notes. Fails if there is no such section, so a release cannot
# be tagged without its changelog entry.
set -eu
version="${1:?usage: release-notes.sh <version>}"
notes=$(awk -v v="$version" '
	/^## / { if (found) exit; if ($2 == v) { found = 1; next } }
	found { print }
' "$(dirname "$0")/../CHANGELOG.md")
if [ -z "$(printf '%s' "$notes" | tr -d '[:space:]')" ]; then
	echo "CHANGELOG.md has no section for $version" >&2
	exit 1
fi
printf '%s\n' "$notes" | sed '/./,$!d'
