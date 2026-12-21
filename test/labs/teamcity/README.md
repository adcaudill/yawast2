# JetBrains TeamCity lab

TeamCity On-Premises for `apps.teamcity`: CVE-2023-42793 (a path ending in `/RPC2` skips authentication), CVE-2024-27198 (a missing page
asked with `?jsp=<path>;.jsp` forwards to that path without
authentication) and CVE-2024-27199 (a few pages behind the login served
through `/res/../`).

| Port | TeamCity | Expected |
|---|---|---|
| 9241 | 2023.11.3 (vulhub's image) | `app.teamcity.cve-2024-27198`, `app.teamcity.cve-2024-27199` |
| 9242 | 2023.11.4 (the official image) | nothing (401 for the REST path and the diagnostics page, 403 for the bypasses) |
| 10732 | 2023.05.3 (the official image) | `app.teamcity.cve-2023-42793`, and the two above |
| 10733 | 2023.05.4 (the official image) | the 2024 two only |
| 10956 | 2026.1.2 | `app.teamcity.cve-2026-63077`, `app.teamcity.cve-2026-136858` |
| 10957 | 2026.1.6 | `app.teamcity.cve-2026-136858` |
| 10958 | 2026.1.7 | nothing |

CVE-2026-63077 (XStream in agent polling, fixed in 2025.11.7 and 2026.1.3)
and CVE-2026-136858 (agent registration, fixed in 2026.1.7, 2026.2.3 and
2026.3) come from the version every page's footer shows (`2026.1.2 (build
222647)`), even the startup page: their proofs are the attacks. Each 2023
release above reports both too. The 2026 releases show their license
screen on the maintenance page; `validate.py` posts
`/mnt/do/acceptLicenseAgreement` there.

The official images' first start shows the license agreement, which
`validate.py` accepts before scanning (else every page redirects to it).

Seven TeamCity servers want more memory than Docker's default VM has
(they're killed), so start and check them in two groups:

```sh
docker compose -f test/labs/teamcity/compose.yaml up -d teamcity-2023113 teamcity-2023114 teamcity-2023053 teamcity-2023054
python3 test/labs/teamcity/validate.py "$(which yawast)" 2023
docker compose -f test/labs/teamcity/compose.yaml down
docker compose -f test/labs/teamcity/compose.yaml up -d teamcity-202612 teamcity-202616 teamcity-202617
python3 test/labs/teamcity/validate.py "$(which yawast)" 2026
docker compose -f test/labs/teamcity/compose.yaml down
```

The check confirms `/app/rest/server` is refused, then asks for
`/yw<random>?jsp=/app/rest/server;.jsp`: the server's description (its
version) is the proof. GET requests only.

For CVE-2023-42793 (before 2023.05.4, any path ending in `/RPC2` skips
authentication), the check asks `/app/rest/users/id:1/tokens` (refused:
401, or to a browser a redirect to sign in) and then the same path with
`/RPC2` by GET: 2023.05.3's REST API answers 405 with `DELETE` and `POST`
allowed (a POST would create an administrator's token; the GET creates
nothing), 2023.05.4 refuses it.

## Generic checks

`http.forbidden-bypass` finds CVE-2024-27199 too, given the diagnostics
page (`/admin/diagnostic.jsp`, which redirects to sign in): it asks for it
after the site's open directories and `../`, and `/res/../` serves it.
`validate.py` runs that scan as well.
