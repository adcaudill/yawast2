# Atlassian Confluence lab

Confluence Data Center 8.5.0 and 8.5.3 (VulnCheck's images) and 8.5.4
(Atlassian's), on one PostgreSQL, for `apps.confluence`.

| Port | Confluence | Expected |
|---|---|---|
| 10980 | 8.5.0 | `app.confluence.cve-2023-22527` (certain), `app.confluence.cve-2023-22515`, `app.confluence.cve-2023-22518` (firm) |
| 10981 | 8.5.3 | `app.confluence.cve-2023-22527` |
| 10982 | 8.5.4 | nothing |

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
was killed. `validate.py` runs 8.5.0 and 8.5.3 together, then 8.5.4.

**CVE-2023-22527.** The check POSTs `/template/aui/text-inline.vm` with
`label` set to the published template injection. Its quote and bracket
characters are written as backslash-u escapes, which Velocity decodes;
sent as plain characters, nothing runs. The `x` parameter holds an
expression that only calls
`ServletActionContext.getResponse().setHeader('X-Yawast-<random>', (a*b))`.
8.5.0 and 8.5.3 answer with that header and the product; 8.5.4 doesn't
set it.

**From the version** (`<meta name="ajs-version-number" content="8.5.0">`,
on the login page):
- CVE-2023-22515 (8.0 to 8.5.1) and CVE-2023-22518: the proofs create an
  administrator, or replace the site with a backup.
- CVE-2022-26134, CVE-2021-26084 and CVE-2019-3396: older lines, covered
  only by the unit tests until a 7.x or 6.x lab is set up the same way.
