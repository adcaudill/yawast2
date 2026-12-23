# Third-party data

yawast embeds the following datasets. Each is refreshed by
`.github/workflows/update-data.yml` (weekly) or `make update-data`.

| Data | Embedded at | Source | Terms |
|------|-------------|--------|-------|
| Software versions and end-of-life dates | `internal/versions/software.json` | [endoflife.date](https://endoflife.date), and the release tags of the projects it doesn't cover (`internal/versions/sources.yaml`), by `scripts/softwareversions`, twice a week (`.github/workflows/update-versions.yml`) | endoflife.date is MIT licensed, Copyright endoflife.date contributors. Versions and tags are facts published by each project. |
| Vulnerable JavaScript libraries | `internal/retire/jsrepository.json` | [RetireJS/retire.js](https://github.com/RetireJS/retire.js) `repository/jsrepository-v5.json` | Apache License 2.0; copy in `internal/retire/LICENSE`. yawast's matching code in `internal/retire` is a port of Retire.js's `node/lib/retire.js`. |
| Mozilla root store | `internal/truststore/roots.json` | The [CCADB](https://www.ccadb.org/) report of certificates in Mozilla's root store (`IncludedCACertificateReportPEMCSV`): roots trusted for websites, with TLS distrust-after dates, converted by `internal/truststore/gen` | Root certificates are public; the report is published by the CCADB for Mozilla's root program. |
| TLS registries | `internal/tlsprobe/data/cipher-suites.csv`, `groups.csv`, `signature-schemes.csv` | IANA's [TLS parameters](https://www.iana.org/assignments/tls-parameters/) registries: cipher suites (`tls-parameters-4.csv`), supported groups (`tls-parameters-8.csv`), and signature schemes (`tls-signaturescheme.csv`), as published | IANA registries are public; see IANA's [terms of use](https://www.iana.org/help/licensing-terms). |
| Apple, Chrome, Microsoft, Android, and Java root stores | `internal/truststore/platforms.json.gz` | The [CCADB](https://www.ccadb.org/)'s report of every root's status in each root program (`AllIncludedRootCertsCSV`), with the certificates from its certificate reports (`AllCertificatePEMsCSVFormat`): the roots each program trusts for TLS servers; Android's from AOSP's Conscrypt module ([`apex/ca-certificates/files`](https://android.googlesource.com/platform/external/conscrypt/+/refs/heads/main/apex/ca-certificates/files)); and Java's from the cacerts of the current [Eclipse Temurin](https://adoptium.net/) LTS JDK. Converted by `internal/truststore/genplatforms` | Root certificates are public; the CCADB publishes its reports for its member root programs; only the certificates are taken from AOSP and the JDK. |
| TLS client profiles | `internal/tlsprobe/data/clients.json` | ClientHellos captured from real clients (browsers, platform TLS stacks, Java, OpenSSL, Python, Node.js, Go) by `scripts/capture-tls-clients.sh`, weekly on Linux, macOS, and Windows | What each client offers (versions, suites, groups, signature algorithms): facts observed from the software. |
| Mozilla TLS guidelines | `internal/tlsprobe/data/mozilla-guidelines.json` | [Mozilla's server-side TLS guidelines](https://ssl-config.mozilla.org/guidelines/latest.json), as published | Mozilla Public License 2.0 ([mozilla/ssl-config-generator](https://github.com/mozilla/ssl-config-generator)). |
| IP-to-ASN (network owner) | `internal/asn/asn.bin.gz` | [iptoasn.com](https://iptoasn.com) `ip2asn-combined.tsv.gz`, rewritten into a compact lookup format by `internal/asn/gen` | Public Domain ([PDDL v1.0](https://opendatacommons.org/licenses/pddl/1.0/)). |
| Content discovery wordlists | `internal/wordlist/files.txt`, `dirs.txt`, `srv.txt`, `subdomains.txt` | yawast-ng `resources/common_file.txt`, `common_dir.txt`, `srv.txt`, and `subdomains.txt` (MIT, Copyright Adam Caudill and Contributors), built from [SecLists](https://github.com/danielmiessler/SecLists); `srv.txt` has a marked section of additions | SecLists is MIT licensed, Copyright Daniel Miessler. These lists are static: they are not part of the weekly refresh. |
| JWT HMAC secrets | `checks/web/jwt-secrets-wallarm.txt.gz` | [wallarm/jwt-secrets](https://github.com/wallarm/jwt-secrets) `jwt.secrets.list`: line endings normalized, blank lines and repeats dropped, gzipped, by `scripts/update-jwt-secrets.sh` | MIT License, Copyright Wallarm; copy in `checks/web/jwt-secrets-wallarm.LICENSE`. |
| Error message signatures | `internal/errmsg/match-rules.tab` | [augustd/burp-suite-error-message-checks](https://github.com/augustd/burp-suite-error-message-checks), by August Detlefsen | Used with the author's permission. The upstream repository does not include a license file; this data is not covered by yawast's MIT license. |

Retire.js patterns that Go's regular expressions cannot express (lookbehind,
backreferences) are skipped at load time; repeat counts above RE2's limit of
1000 are widened (`{m,n}` becomes `{m,}`), which keeps every original match.

The embedded error message signatures are kept identical to upstream, so the
weekly refresh never undoes a local change. yawast's changes live elsewhere:
changes to upstream's rules (word boundaries on WebSEAL error codes, an ASP.NET
stack frame kept to one line) are applied at load time from `overrides` in
`internal/errmsg/errmsg.go`, keyed by the exact upstream pattern, and a test
fails when upstream changes one of those patterns, so the override is
reviewed rather than lost; yawast's own rules (Node's sqlite3 errors) are in
`internal/errmsg/match-rules.local.tab`, read after upstream's. These local
rules are yawast's, under its MIT license.
