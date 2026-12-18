# Nginx UI lab

Nginx UI (installation skipped, as vulhub's lab) for `apps.nginx-ui`
(CVE-2026-27944): `/api/backup` is registered without authentication and
sends the full backup with its key in `X-Backup-Security`.

| Port | Nginx UI | Expected |
|---|---|---|
| 10081 | 2.3.2 (vulhub's image) | `app.nginx-ui.cve-2026-27944` |
| 10082 | 2.3.3 (vulhub's build on the official 2.3.3 image; `fixed/`) | nothing (403) |

```sh
docker compose -f test/labs/nginx-ui/compose.yaml up -d --build
python3 test/labs/nginx-ui/validate.py
docker compose -f test/labs/nginx-ui/compose.yaml down
```

The check asks for `/api/backup` once; it keeps neither the archive nor
the key (`X-Backup-Security` is redacted in the evidence), which
`validate.py` confirms.
