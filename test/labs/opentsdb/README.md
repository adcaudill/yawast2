# OpenTSDB lab

OpenTSDB with HBase in the same container (vulhub's images, no
authentication as it ships), for `apps.opentsdb`.

| Port | OpenTSDB | Expected |
|---|---|---|
| 10819 | 2.4.0 | `app.opentsdb.cve-2020-35476` (`yrange`), `app.opentsdb.cve-2023-25826` (`key`) |
| 10820 | 2.4.1 | `app.opentsdb.cve-2023-25826` |
| 10821 | 2.5.0-RC1 (`fixed/`) | nothing |

```sh
docker compose -f test/labs/opentsdb/compose.yaml up -d --build   # emulated on Apple silicon; a minute or two to start
python3 test/labs/opentsdb/validate.py
docker compose -f test/labs/opentsdb/compose.yaml down
```

A graph (`/q`) writes its parameters into a gnuplot script and runs it.
`yrange` takes a gnuplot expression, whose `system()` runs a shell
(CVE-2020-35476); 2.4.1 checks it, but `key` can end its line with a
semicolon and start gnuplot's `system` command (CVE-2023-25826). The check
asks a metric's graph with each running `sleep(n)`, timed against
controls (`inject.ConfirmDelay`), with a random extra parameter on every
request so OpenTSDB's graph cache can't answer it.

A graph needs a metric with data. The lab has none, so the validator
scans at `--level intrusive`: the check stores one data point under
`yawast.<random>` (OpenTSDB creates metrics on write as it ships) and
waits until a query finds it, since HBase writes behind. At `safe` it
only uses metrics `/api/suggest` lists.

No 2.5 package is published; `fixed/` puts the 2.5.0-RC1 jar, which has
the `key` fix (OpenTSDB pull request 2275), in vulhub's 2.4.1 image. Its
`/api/version` has no `short_revision`, so the check knows OpenTSDB by
`repo_status`.
