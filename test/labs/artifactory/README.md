# JFrog Artifactory lab

JFrog Artifactory OSS from JFrog's images, on one PostgreSQL (a database
each), for `apps.artifactory`.

| Port | Artifactory | Expected |
|---|---|---|
| 10962 | 7.133.10 | `app.artifactory.cve-2026-42018`, `app.artifactory.cve-2026-42016`, `app.artifactory.cve-2026-82329` |
| 10963 | 7.133.27 | `app.artifactory.cve-2026-42018`, `app.artifactory.cve-2026-82329` |
| 10964 | 7.133.29 | nothing |

```sh
python3 test/labs/artifactory/validate.py   # starts each server in turn, a few minutes each
docker compose -f test/labs/artifactory/compose.yaml down -v
```

These releases need an external database: without one, Artifactory
can't work out the database type and its services never join.

**CVE-2026-42018.** `POST /access/api/v1/aws/token` is refused (401,
"Aws request has failed"). With a trailing slash, the request skips
authentication. Without a body it fails in the resource itself (500, a
`NullPointerException` on `expiresIn`). With `{"expires_in":60}`,
7.133.10 and 7.133.27 issue a token whose subject is
`jfac@…/users/anonymous`. On 7.133.29 both paths are refused. The report
shows the token cut to its first 16 characters.

**CVE-2026-42016 and CVE-2026-82329** come from the version
(`/artifactory/api/system/version`), which needs authentication. The
check reads it with the anonymous token, read-only. Their proofs mint an
administrator's token (42016's scope bypass) or join the registry
(82329), so they aren't tried. A server with CVE-2026-82329 but not
CVE-2026-42018 (7.133.28, 7.146.8 to 7.146.36, 7.161) isn't found, since
there's no token to read its version with.
