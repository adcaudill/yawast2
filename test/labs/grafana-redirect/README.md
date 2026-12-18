# Grafana redirect lab

Grafana for `apps.grafana-redirect` (CVE-2025-4123): the static file
handler cleans an encoded climb out of `/public/` and redirects to the
result, so `/public/..%2F%5c<host>%2F%3F%2F..%2F..` is redirected to
`/\<host>/?/../../`, which browsers follow to that host.

| Port | Grafana | Expected |
|---|---|---|
| 10321 | 11.6.0 | `app.grafana.cve-2025-4123` |
| 10322 | 11.6.2 (fixed) | nothing (a redirect to `/`) |

A dedicated check, not the generic `inject.redirect`, which finds
nothing here: the path's shape (a climb out of a static directory, ending
in an encoded `?`) is the handler's own.

```sh
docker compose -f test/labs/grafana-redirect/compose.yaml up -d
python3 test/labs/grafana-redirect/validate.py
docker compose -f test/labs/grafana-redirect/compose.yaml down
```
