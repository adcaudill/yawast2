# Fortinet FortiWeb lab

FortiWeb 7.6.3 from VulnCheck's image, for `apps.fortiweb`. No fixed
release (7.6.5 or later) has an image.

| Port | FortiWeb | Expected |
|---|---|---|
| 10976 (https) | 7.6.3 | `app.fortiweb.cve-2025-64446` (firm) |

```sh
docker compose -f test/labs/fortiweb/compose.yaml up -d
python3 test/labs/fortiweb/validate.py
docker compose -f test/labs/fortiweb/compose.yaml down
```

The image takes a few minutes to start, and needs `privileged`. Without
it, the web server starts but never listens. It serves the management
interface's HTTPS on port 43 and its HTTP on port 8, not 443 and 80.

**CVE-2025-64446.** `GET /api/v2.0/cmdb/system/admin%3F/../../../../../cgi-bin/fwbcgi`,
sent as written, answers `{"errcode": "0", "message": "(null)"}` (200).
Asked directly, `/cgi-bin/fwbcgi` answers 500 ("The REST API has
invalid URL"), and `/api/v2.0/cmdb/system/admin` answers 401. The
exploit adds a `CGIINFO` header naming an administrator, then posts a
new admin account. The check sends neither.

Also tried here, and not found:
- **CVE-2025-25257**, the Fabric Connector's token SQL injection
  (`/api/fabric/device/status`, `Authorization: Bearer AAAAAA'or'1'='1`).
  Every token, including a timed `sleep()`, was refused at once (401), so
  this image never queries the token.
- **CVE-2026-142383** affects 7.6.5 and later.
- **CVE-2025-58034** needs a signed-in administrator.
