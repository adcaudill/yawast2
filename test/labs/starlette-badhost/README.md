# Starlette BadHost lab

A Starlette app (`app/app.py`) whose middleware lets public paths (`/`,
`/login`, `/health`) through by `request.url.path` and asks for a token
elsewhere, as many FastAPI and Starlette apps do, for the generic
`http.forbidden-bypass` (CVE-2026-48710, "BadHost").

| Port | Starlette | Expected |
|---|---|---|
| 10916 | 1.0.0 | `http.forbidden.bypass` on `/admin` ("path in the Host header (/)") |
| 10917 | 1.0.1 | nothing |

```sh
docker compose -f test/labs/starlette-badhost/compose.yaml up -d --build
python3 test/labs/starlette-badhost/validate.py
docker compose -f test/labs/starlette-badhost/compose.yaml down
```

Before 1.0.1, Starlette rebuilds `request.url` as `http://{Host}{path}`
and parses it again, without checking the Host header: with
`Host: example.com/?yw=`, the URL is `http://example.com/?yw=/admin`,
whose path is `/`, while the router routes `/admin`. The bypass check
now sends refused pages with `/`, `/login` and `/health` after the host,
by hand (Go's client won't send such a header), and holds the answer to
the same request for a page that doesn't exist as the control. 1.0.1
validates the header and falls back to the server's address.
