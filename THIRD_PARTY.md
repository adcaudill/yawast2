# Third-party data

yawast embeds the following datasets. Each is refreshed by
`.github/workflows/update-data.yml` (weekly) or `make update-data`.

| Data | Embedded at | Source | Terms |
|------|-------------|--------|-------|
| Current software versions | `internal/versions/current_versions.json` | [adcaudill/current_versions](https://github.com/adcaudill/current_versions) | MIT License, Copyright Adam Caudill |
| Error message signatures | `internal/errmsg/match-rules.tab` | [augustd/burp-suite-error-message-checks](https://github.com/augustd/burp-suite-error-message-checks), by August Detlefsen | Used with the author's permission. The upstream repository does not include a license file; this data is not covered by yawast's MIT license. |

Local adjustments to the error message signatures (for example, word
boundaries on WebSEAL error codes) are applied at load time in
`internal/errmsg/errmsg.go`; the embedded file is kept identical to upstream.
