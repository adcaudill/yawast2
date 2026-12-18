# Budibase lab

Budibase (the all-in-one image) for `apps.budibase-webhook`
(CVE-2026-31816): the app server's authorization lets through any request
whose URL, query string included, matches a webhook path, so
`?/webhooks/trigger` skips it.

| Port | Budibase | Expected |
|---|---|---|
| 10141 | 3.31.4 | `app.budibase.cve-2026-31816` |
| 10142 | 3.31.7 (fixed) | nothing |

The advisory names 3.31.4 as the last affected release, but 3.31.5 and
3.31.6 carry the same code; the fix (an anchored path match) is first in
3.31.7. The images are multi-arch: on Apple silicon, pull them for arm64
(`docker pull --platform linux/arm64 ...`), as CouchDB doesn't start
under amd64 emulation. They take a few minutes to start.

```sh
docker compose -f test/labs/budibase/compose.yaml up -d
python3 test/labs/budibase/validate.py
docker compose -f test/labs/budibase/compose.yaml down -v
```

The check asks `/api/integrations`, a list of Budibase's connectors that
holds nothing about the site, once plainly (401) and once with the
webhook path appended. It skips servers whose `/api/system/status`
reports 3.31.7 or later; 3.31.7 answers the probe with 401 as well.
