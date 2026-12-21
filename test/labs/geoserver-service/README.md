# GeoServer service security lab

GeoServer from OSGeo's images, with its demo data and its default service
security (`wfs.CreateStoredQuery` and `wfs.DropStoredQuery` for
administrators), for `apps.geoserver-service` (CVE-2026-129243).

| Port | GeoServer | Expected |
|---|---|---|
| 10939 | 2.28.5 | `app.geoserver.cve-2026-129243` |
| 10940 | 2.28.6 | nothing |

```sh
docker compose -f test/labs/geoserver-service/compose.yaml up -d
python3 test/labs/geoserver-service/validate.py
docker compose -f test/labs/geoserver-service/compose.yaml down
```

Before 2.27.7, 2.28.6 and 3.0.2, the service security matches the
service's name as given, while the dispatcher strips a prefix, so
`service=x/WFS` gets past the rules: the reported chain creates a stored
query that way, then injects into it. The check asks WFS (through
`/geoserver/ows`) to drop a stored query that doesn't exist: as
`service=WFS`, both answer 401; as `service=x/WFS`, 2.28.5's WFS answers
that the query doesn't exist, 2.28.6 still 401. Nothing exists to drop.
