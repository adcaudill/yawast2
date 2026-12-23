# Releasing

Releases are built by GitHub Actions (`.github/workflows/release.yml`) with
GoReleaser (`.goreleaser.yaml`): binaries for Linux, macOS, and Windows on
amd64 and arm64. The macOS binaries are signed with the Developer ID
certificate and notarized by Apple. The result is a draft GitHub release, with
the version's `CHANGELOG.md` section as its notes.

## Making a release

1. Change the version's heading in `CHANGELOG.md` from `In Development` to the
   release date (`## 0.14.0 - 2026-12-10`), run `scripts/update-site-data.sh`
   (the website shows the latest dated version, and CI checks the data is
   current), and merge that to `main`.
2. Check that the software versions the release will embed are at most a week
   old: `go run ./scripts/softwareversions -check 7`. The `update-versions`
   workflow keeps them so; if they're older, see why it fails, or run it.
3. Tag the commit and push the tag:

   ```sh
   git tag -s v0.14.0 -m "yawast 0.14.0"
   git push origin v0.14.0
   ```

4. The workflow runs the tests, then waits for approval in the `release`
   environment (Actions → the run → Review deployments). Once approved, it
   builds, signs and notarizes the macOS binaries, creates a draft release,
   and pushes the container images (`ghcr.io/adcaudill/yawast:<version>` and
   `:<version>-chrome`, plus `:latest` and `:chrome` for non-prereleases,
   for linux/amd64 and linux/arm64). The images are public as soon as they
   are pushed, before the draft is published. It then attests build
   provenance for the archives, the checksums file, and both images
   (`gh attestation verify`; the action checks it from 0.16.0).
5. Review the draft release, then publish it.
6. Homebrew: the tap's update workflow (`adcaudill/homebrew-tap`,
   `.github/workflows/update.yml`) checks for new releases daily. It verifies
   the archives against the release's checksums, installs and tests the
   formula, checks that the installed binary is still signed and notarized,
   and opens a pull request to merge. Run it by hand to pick up a release
   at once.

A tag without a `CHANGELOG.md` section fails before anything is built, and a
release job with any signing secret missing fails rather than shipping
unsigned macOS binaries.

The first push creates the `yawast` package on GHCR as private: once, make it
public (the package's settings → Change visibility) and link it to the
repository, so `docker pull` works without signing in.

## Dry run

Run the workflow by hand (Actions → release → Run workflow, on `main`). It goes
through the same approval, build, signing, and notarization, publishes
nothing, and keeps the archives as a workflow artifact for 7 days. This is the
way to check the signing setup before tagging.

## The release environment

The `release` environment requires approval from @adcaudill. It may only be
used by `v*` tags, and by `main` for dry runs. It holds:

| Name | Kind | Contents |
|---|---|---|
| `MACOS_SIGN_P12` | secret | The Developer ID Application certificate and key (`.p12`), base64-encoded |
| `MACOS_SIGN_PASSWORD` | secret | The `.p12` file's password |
| `MACOS_NOTARY_KEY` | secret | The App Store Connect API key (`AuthKey_<id>.p8`), base64-encoded |
| `MACOS_NOTARY_KEY_ID` | variable | The API key's ID |
| `MACOS_NOTARY_ISSUER_ID` | variable | The API key's issuer ID |

To replace one (for example, a renewed certificate):

```sh
base64 -i Certificates.p12 | gh secret set MACOS_SIGN_P12 --env release --repo adcaudill/yawast2
gh secret set MACOS_SIGN_PASSWORD --env release --repo adcaudill/yawast2   # prompts for the value
```

## Versions

Versions continue yawast-ng's numbering: 0.13.0 was not released, and yawast
(this rewrite) starts at 0.14.0. The binary reports the tag's version
(`yawast version`), set at build time in `internal/version`.
