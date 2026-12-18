# ownCloud lab

ownCloud Server for `apps.owncloud-graphapi` (CVE-2023-49103: graphapi's
bundled library ships a test page calling `phpinfo()`, reached past the
rewrite rules with a path ending in `/.css`) and
`apps.owncloud-signed-url` (CVE-2023-49105: a pre-signed WebDAV URL for a
user without a signing key, the default, verifies against an empty key).

| Port | ownCloud | Expected |
|---|---|---|
| 10041 | 10.12.1 (vulhub's image) | `app.owncloud.cve-2023-49103`, `app.owncloud.cve-2023-49105` |
| 10042 | 10.13.4 (the official image) | nothing: its version (`/status.php`) rules both probes out; the page redirects, and the pre-signed PROPFIND is refused (401) |

```sh
docker compose -f test/labs/owncloud/compose.yaml up -d
python3 test/labs/owncloud/validate.py
docker compose -f test/labs/owncloud/compose.yaml down
```

The check keeps the names of environment variables that look like secrets
(`OWNCLOUD_ADMIN_PASSWORD`, ...), never the page; `validate.py` confirms
the lab's admin password is nowhere in the report.

The pre-signed PROPFIND (Depth: 0) is for `admin`, the usual
administrator's name, and reads only the folder's own properties.
