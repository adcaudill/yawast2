# APISIX Dashboard lab

Apache APISIX Dashboard for `apps.apisix-dashboard` (CVE-2021-45232): the
Manager API's `/apisix/admin/migrate/export` and `/import` skip its
authentication. One etcd; APISIX itself isn't needed.

| Port | Dashboard | Expected |
|---|---|---|
| 9301 | 2.9.0 (vulhub's image) | `app.apisix-dashboard.cve-2021-45232` |
| 9302 | 2.10.1 (the official `-alpine` image; there is no plain 2.10.1 tag) | nothing; its version (`/apisix/admin/tool/version`) rules the probe out, and its export asks for a token |

`conf.yaml` is vulhub's configuration, with lab-only credentials.

```sh
docker compose -f test/labs/apisix-dashboard/compose.yaml up -d
python3 test/labs/apisix-dashboard/validate.py
docker compose -f test/labs/apisix-dashboard/compose.yaml down
```

The check reads the version endpoint, confirms `/apisix/admin/routes` is
refused, and asks for the export. It keeps the export's section names
(Routes, Consumers, ...), not the configuration. GET requests only.
