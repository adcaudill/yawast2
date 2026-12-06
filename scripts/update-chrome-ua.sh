#!/bin/sh
# Sets the Chrome major version in the default User-Agent to the current
# stable release, from Google's version history API. Run from the
# repository root.
set -eu
url="https://versionhistory.googleapis.com/v1/chrome/platforms/mac/channels/stable/versions?pageSize=1"
dest="internal/version/version.go"
major="$(curl -fsSL --max-time 30 "$url" | sed -n 's/.*"version": *"\([0-9][0-9]*\)\..*/\1/p' | head -n 1)"
case "$major" in
  [0-9][0-9]*) ;;
  *) echo "no Chrome version in the response" >&2; exit 1 ;;
esac
current="$(sed -n 's/^[[:space:]]*chromeVersion = "\([0-9]*\)"$/\1/p' "$dest")"
if [ -z "$current" ]; then
  echo "chromeVersion not found in $dest" >&2
  exit 1
fi
# Never go backwards (the API can briefly report an older release).
if [ "$major" -le "$current" ]; then
  echo "Chrome $current is current"
  exit 0
fi
sed "s/^\([[:space:]]*chromeVersion = \)\"$current\"$/\1\"$major\"/" "$dest" > "$dest.tmp"
mv "$dest.tmp" "$dest"
go test ./internal/version/ >/dev/null
echo "updated Chrome $current -> $major in $dest"
