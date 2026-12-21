# Grafana SQL expressions lab

Grafana with DuckDB on the PATH (vulhub's recipe, MIT; `base/grafana/11.0.0`),
built from `app/`, for `apps.grafana-sql`.

| Port | Grafana | Expected (signed in) |
|---|---|---|
| 10862 | 11.0.0 | `app.grafana.cve-2024-9264` |
| 10863 | 11.0.6 | nothing ("Query data error") |

```sh
docker compose -f test/labs/grafana-sql/compose.yaml up -d --build
python3 test/labs/grafana-sql/validate.py
docker compose -f test/labs/grafana-sql/compose.yaml down
```

SQL expressions hand the query to DuckDB as written, for any user who
may query (a Viewer). The check posts `/api/ds/query` the expression
`SELECT content FROM read_blob('/etc/passwd')`; the answer holds the file
(its newlines written `\x0A`). It needs the scan's credentials: the
validator passes Grafana's default admin:admin as a Basic `Authorization`
header (`--header`); without credentials the check notes the 401 and
stops.
