# ownCloud lab

ownCloud Server for `apps.owncloud-graphapi` (CVE-2023-49103): graphapi's
bundled library ships a test page calling `phpinfo()`, reached past the
rewrite rules with a path ending in `/.css`.

| Port | ownCloud | Expected |
|---|---|---|
| 10041 | 10.12.1 (vulhub's image) | `app.owncloud.cve-2023-49103` |
| 10042 | 10.13.4 (the official image) | nothing: its version (`/status.php`) rules the probe out, and the page redirects |

```sh
docker compose -f test/labs/owncloud/compose.yaml up -d
python3 test/labs/owncloud/validate.py
docker compose -f test/labs/owncloud/compose.yaml down
```

The check keeps the names of environment variables that look like secrets
(`OWNCLOUD_ADMIN_PASSWORD`, ...), never the page; `validate.py` confirms
the lab's admin password is nowhere in the report.
