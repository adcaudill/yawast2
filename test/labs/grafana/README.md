# Grafana lab

Grafana from vulhub's images, for `apps.grafana-traversal`
(CVE-2021-43798): the route serving plugins' static files doesn't check
the path, so `../` reaches any file.

| Port | Grafana | Expected |
|---|---|---|
| 9911 | 8.2.6 | `app.grafana.cve-2021-43798` |
| 9912 | 8.5.4 | nothing ("Plugin file not found"); its version rules the check out |

```sh
docker compose -f test/labs/grafana/compose.yaml up -d
python3 test/labs/grafana/validate.py
docker compose -f test/labs/grafana/compose.yaml down
```

The check reads Grafana's own `conf/defaults.ini` (no secrets) through a
bundled plugin (`alertlist`, and others if that's removed). The root
redirects to `/login`, whose boot data shows Grafana and its version.

## Generic checks

`http.static-traversal` finds 8.2.6 too: `discovery.product-endpoints`
recognizes Grafana and names the bundled plugins' directories
(`/public/plugins/alertlist/`), which nothing links to, and the plain
climb out of them reads /etc/passwd. `validate.py` expects both findings.
