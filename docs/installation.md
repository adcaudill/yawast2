---
layout: doc
title: Installation
permalink: /installation/
description: Install yawast with Homebrew, a release download, a container image, or Go.
lede: yawast is a single static binary for macOS, Linux, and Windows, on amd64 and arm64. It needs no runtime or other dependencies.
---

## Homebrew

On macOS and Linux:

```sh
brew install adcaudill/tap/yawast
```

`brew upgrade` picks up new releases.

## Download a release

Every [release]({{ site.github }}/releases/latest) has archives for each platform, and a checksums file:

| Platform | Archive |
|---|---|
| macOS (Apple silicon, Intel) | `yawast_<version>_darwin_arm64.tar.gz`, `..._darwin_amd64.tar.gz` |
| Linux | `yawast_<version>_linux_amd64.tar.gz`, `..._linux_arm64.tar.gz` |
| Windows | `yawast_<version>_windows_amd64.zip`, `..._windows_arm64.zip` |

Unpack the archive and put `yawast` (`yawast.exe` on Windows) somewhere on your `PATH`:

```sh
tar xzf yawast_{{ site.data.release.version }}_linux_amd64.tar.gz
sudo install yawast /usr/local/bin/
yawast version
```

### Verifying a download

Check the archive against the release's checksums file:

```sh
shasum -a 256 -c --ignore-missing yawast_{{ site.data.release.version }}_checksums.txt
```

From 0.16.0, releases also carry build provenance: an attestation, signed by GitHub, that the archive (or image) was built by yawast's release workflow from its tagged source. Check it with the GitHub CLI:

```sh
gh attestation verify yawast_{{ site.data.release.version }}_linux_amd64.tar.gz --repo adcaudill/yawast2
gh attestation verify oci://ghcr.io/adcaudill/yawast:{{ site.data.release.version }} --repo adcaudill/yawast2
```

The GitHub Action checks it when it installs yawast.

The macOS binaries are signed with a Developer ID certificate and notarized by Apple, so Gatekeeper runs them without warnings. To check the signature yourself:

```sh
codesign -dv yawast 2>&1 | grep TeamIdentifier    # TeamIdentifier=2QZH4ZXY32
```

## Container image

Images for linux/amd64 and linux/arm64 are on GitHub's registry: `ghcr.io/adcaudill/yawast` (the binary on a minimal base, about 10 MB) and its `-chrome` tags, which add Chromium for [signing in](/usage/) and client-rendered applications.

```sh
docker run --rm ghcr.io/adcaudill/yawast scan https://staging.example.com
docker run --rm ghcr.io/adcaudill/yawast:chrome scan https://app.example.com --login-user ci-bot
```

Tags: `latest` and `chrome` follow the newest release; `<version>` and `<version>-chrome` pin one. Mount a directory to read a config file or write reports: `-v "$PWD:/work" ... --config yawast.yaml -o report.json`.

## Build from source

With [Go](https://go.dev/dl/) installed:

```sh
go install github.com/adcaudill/yawast2/cmd/yawast@latest
```

## Optional: Chrome for JavaScript applications

To find the links, forms, and API calls of client-rendered applications (React, Vue, Angular, and the like), yawast loads them in headless Chrome or Chromium. It finds an installed browser by itself, and `--browser` points it at another. Without one, the scan still runs, and the report notes which checks had less to test. Signing in for authenticated scans also uses the browser.

## Next steps

- [Using yawast](/usage/): your first scan, choosing checks, and levels.
- [CI pipelines](/ci/): fail builds on findings and upload SARIF.
- [AI agents](/mcp/): connect Claude or another MCP client.
