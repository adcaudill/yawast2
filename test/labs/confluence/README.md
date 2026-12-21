# Atlassian Confluence lab

Confluence Data Center 8.5.0 and 8.5.3 (VulnCheck's images), and 8.5.4,
9.2.26, 7.4.9 and 7.4.18 (Atlassian's), on one PostgreSQL, for
`apps.confluence`.

| Port | Confluence | Expected |
|---|---|---|
| 10980 | 8.5.0 | `app.confluence.cve-2023-22527` (certain), `app.confluence.cve-2023-22515`, `app.confluence.cve-2023-22518` (firm) |
| 10981 | 8.5.3 | `app.confluence.cve-2023-22527`, `app.confluence.cve-2026-21589` |
| 10982 | 8.5.4 | `app.confluence.cve-2026-21589` |
| 10992 | 9.2.26 | nothing |
| 10994 | 7.4.9 | `app.confluence.cve-2021-26085`, `app.confluence.cve-2026-21589` (certain), `app.confluence.cve-2022-26134`, `app.confluence.cve-2021-26084`, `app.confluence.cve-2023-22518` (firm) |
| 10995 | 7.4.18 | `app.confluence.cve-2026-21589`, `app.confluence.cve-2023-22518` |

```sh
python3 test/labs/confluence/validate.py   # starts, sets up and scans each group, about 20 minutes
docker compose -f test/labs/confluence/compose.yaml down -v
```

**Setup.** A fresh Confluence sends every page to its setup wizard,
which wants a license and an external database. `setup.py` walks it:
1. The license: Atlassian's published "10 user Confluence Data Center
   license, expires in 3 hours", for testing apps. It's read from their
   [timebomb licenses page](https://developer.atlassian.com/platform/marketplace/timebomb-licenses-for-testing-server-apps/)
   at run time, or from a file with `--key`.
2. Non-clustered: the "Next" button posts the cluster form with
   `newCluster=skipCluster`.
3. PostgreSQL (`postgres`, a database per server).
4. An empty site, internal users, and `admin` / `lab-only-password`.

The license expires three hours after it's applied. A lab kept longer
than that needs `down -v` and a fresh setup.

Three servers, at about 3 GB each, don't fit in Docker's default VM: one
was killed. `validate.py` runs them two at a time: 8.5.0 and 8.5.3, then 8.5.4 and
9.2.26, then 7.4.9 and 7.4.18. Confluence 7's setup has an extra "Get
apps" step, which `setup.py` skips with no apps.

**CVE-2023-22527.** The check POSTs `/template/aui/text-inline.vm` with
`label` set to the published template injection. Its quote and bracket
characters are written as backslash-u escapes, which Velocity decodes;
sent as plain characters, nothing runs. The `x` parameter holds an
expression that only calls
`ServletActionContext.getResponse().setHeader('X-Yawast-<random>', (a*b))`.
8.5.0 and 8.5.3 answer with that header and the product; 8.5.4 doesn't
set it.

**CVE-2026-21589.** watchTowr's path for Confluence,
`/s/1/_/download/resources/com.atlassian.confluence.plugins.dashboard-actions/images/`
followed by eight `..::` segments and `WEB-INF::web.xml`, serves the
deployment descriptor (`<display-name>Confluence</display-name>`) on
8.5.3 and 8.5.4. 9.2.26 answers 404, and so does VulnCheck's 8.5.0 for
every segment count from 6 to 10. This is unexplained: 8.5.0 has the same
`images/` resource and the same web resource library (6.1.0) as 8.5.3,
and differs only in `atlassian-plugins-webresource-common` (7.2.0 against
7.2.2). The report keeps only the marker.

**CVE-2021-26085.** `/s/<random>/_/;/WEB-INF/web.xml` serves the
descriptor on 7.4.9 and answers 404 on 7.4.18. It's the same flaw as
Jira's CVE-2021-26086.

**From the version** (`<meta name="ajs-version-number" content="8.5.0">`,
on the login page):
- CVE-2023-22515 (8.0 to 8.5.1) and CVE-2023-22518: the proofs create an
  administrator, or replace the site with a backup.
- CVE-2022-26134 and CVE-2021-26084: reported on 7.4.9, not on 7.4.18.
- CVE-2019-3396 (6.x): covered only by the unit tests.
