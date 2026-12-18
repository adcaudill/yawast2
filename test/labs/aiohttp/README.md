# aiohttp lab

An aiohttp app serving `/static/` with `follow_symlinks=True`, for
`apps.aiohttp-static` (CVE-2024-23334): before 3.9.2 such a route doesn't
keep requests inside its directory.

| Port | aiohttp | Expected |
|---|---|---|
| 9221 | 3.9.1 | `app.aiohttp.cve-2024-23334` |
| 9222 | 3.9.2 | nothing; its version (the `Server` header) rules the check out |

```sh
docker compose -f test/labs/aiohttp/compose.yaml up -d --build
python3 test/labs/aiohttp/validate.py
docker compose -f test/labs/aiohttp/compose.yaml down
```

The check asks for `/etc/passwd` from the directories the pages load
assets from (and `/static/`) through eight `../`, sent as written.
