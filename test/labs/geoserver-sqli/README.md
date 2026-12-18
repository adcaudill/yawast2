# GeoServer SQL injection lab

GeoServer with a PostGIS layer, for `apps.geoserver-sqli`
(CVE-2023-25157): OGC filter functions such as `strStartsWith` are encoded
into a JDBC store's SQL without escaping.

| Port | GeoServer | Expected |
|---|---|---|
| 10211 | 2.22.1 (vulhub's image) | `app.geoserver.cve-2023-25157` |
| 10212 | 2.22.2 (fixed, the official image) | nothing |

`setup.sh` (a one-off container) gives each server vulhub's layer over the
REST API: workspace `lab`, PostGIS store `pg` (one database each, from
`init.sql`), table `example` with a `name` string. The demo data's
shapefile layers have no SQL behind them; the check tries other
namespaces first.

```sh
docker compose -f test/labs/geoserver-sqli/compose.yaml up -d
python3 test/labs/geoserver-sqli/validate.py
docker compose -f test/labs/geoserver-sqli/compose.yaml down -v
```

The injected SQL casts a random marker and a product to an integer, and
the database's error names it: a SELECT of constants.
