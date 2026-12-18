# Metabase GeoJSON lab

Metabase, not set up, for `apps.metabase`'s probe of CVE-2021-41277:
`/api/geojson` fetches the URL it's given, `file:` included, without
credentials.

| Port | Metabase | Expected |
|---|---|---|
| 9271 | 0.40.4 (vulhub's image) | `app.metabase.cve-2021-41277` |
| 9272 | 0.40.5 (the official image) | nothing (403) |

```sh
docker compose -f test/labs/metabase-geojson/compose.yaml up -d
python3 test/labs/metabase-geojson/validate.py
docker compose -f test/labs/metabase-geojson/compose.yaml down
```

The check asks `/api/geojson?url=file:/etc/passwd`, once Metabase's
`/api/session/properties` names it.
