# Apache Flink lab

Flink's job manager for `apps.flink` (CVE-2020-17519): the REST API's log
handler decodes the file name twice, so `..%252f` climbs out.

| Port | Flink | Expected |
|---|---|---|
| 9371 | 1.11.2 (vulhub's image) | `app.flink.cve-2020-17519` |
| 9372 | 1.11.3 (the official image) | nothing; its version (from `/config`) rules the probe out |

```sh
docker compose -f test/labs/flink/compose.yaml up -d
python3 test/labs/flink/validate.py
docker compose -f test/labs/flink/compose.yaml down
```

The check reads `/config` (Flink and its version) and, on 1.11.0 to
1.11.2, requests `/etc/passwd` through
`/jobmanager/logs/..%252f…etc%252fpasswd`, sent as written. 1.11.3 answers
that path with a 404 when tried by hand.

## Generic checks

`http.static-traversal` finds 1.11.2 too: `discovery.product-endpoints`
recognizes Flink's dashboard and names `/jobmanager/logs/`, and the
double-encoded climb (`..%252f`) out of it reads /etc/passwd.
`validate.py` expects both findings.
