# JetBrains TeamCity lab

TeamCity On-Premises for `apps.teamcity` (CVE-2024-27198): a missing page
asked with `?jsp=<path>;.jsp` forwards to that path without
authentication.

| Port | TeamCity | Expected |
|---|---|---|
| 9241 | 2023.11.3 (vulhub's image) | `app.teamcity.cve-2024-27198` |
| 9242 | 2023.11.4 (the official image) | nothing (401 for the REST path, 403 for the bypass) |

The official image's first start shows the license agreement, which
`validate.py` accepts before scanning (else every page redirects to it).

```sh
docker compose -f test/labs/teamcity/compose.yaml up -d
python3 test/labs/teamcity/validate.py
docker compose -f test/labs/teamcity/compose.yaml down
```

The check confirms `/app/rest/server` is refused, then asks for
`/yw<random>?jsp=/app/rest/server;.jsp`: the server's description (its
version) is the proof. GET requests only.
