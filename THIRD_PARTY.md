# Third-party data

yawast embeds the following datasets. Each is refreshed by
`.github/workflows/update-data.yml` (weekly) or `make update-data`.

| Data | Embedded at | Source | Terms |
|------|-------------|--------|-------|
| Current software versions | `internal/versions/current_versions.json` | [adcaudill/current_versions](https://github.com/adcaudill/current_versions) | MIT License, Copyright Adam Caudill |
| Vulnerable JavaScript libraries | `internal/retire/jsrepository.json` | [RetireJS/retire.js](https://github.com/RetireJS/retire.js) `repository/jsrepository-v5.json` | Apache License 2.0; copy in `internal/retire/LICENSE`. yawast's matching code in `internal/retire` is a port of Retire.js's `node/lib/retire.js`. |
| Content discovery wordlists | `internal/wordlist/files.txt`, `internal/wordlist/dirs.txt` | yawast-ng `resources/common_file.txt` and `common_dir.txt` (MIT, Copyright Adam Caudill and Contributors), built from [SecLists](https://github.com/danielmiessler/SecLists) | SecLists is MIT licensed, Copyright Daniel Miessler. These lists are static: they are not part of the weekly refresh. |
| Error message signatures | `internal/errmsg/match-rules.tab` | [augustd/burp-suite-error-message-checks](https://github.com/augustd/burp-suite-error-message-checks), by August Detlefsen | Used with the author's permission. The upstream repository does not include a license file; this data is not covered by yawast's MIT license. |

Retire.js patterns that Go's regular expressions cannot express (lookbehind,
backreferences) are skipped at load time; repeat counts above RE2's limit of
1000 are widened (`{m,n}` becomes `{m,}`), which keeps every original match.

Local adjustments to the error message signatures (for example, word
boundaries on WebSEAL error codes) are applied at load time in
`internal/errmsg/errmsg.go`; the embedded file is kept identical to upstream.
