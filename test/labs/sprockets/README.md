# Rails Sprockets lab

vulhub's Rails 5.0.7 app, in development mode, for `apps.sprockets`
(CVE-2018-3760): the live asset server decodes a `file://` asset name
twice, so `%252e%252e` climbs out of the load paths.

| Port | Sprockets | Expected |
|---|---|---|
| 9381 | 3.7.1 (vulhub's image) | `app.sprockets.cve-2018-3760` |
| 9382 | 3.7.2 (vulhub's image with Sprockets updated; `fixed/`) | nothing (403) |

```sh
docker compose -f test/labs/sprockets/compose.yaml up -d --build
python3 test/labs/sprockets/validate.py
docker compose -f test/labs/sprockets/compose.yaml down
```

The check asks for `/assets/file:%2f%2f/etc/passwd`, whose error lists
the load paths, then for `/etc/passwd` from the first one through
`%252e%252e/` segments (one more than the path's depth). Two GET
requests.
