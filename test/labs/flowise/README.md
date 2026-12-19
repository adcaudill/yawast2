# Flowise lab

Flowise with its API behind a username and password (`FLOWISE_USERNAME`,
`FLOWISE_PASSWORD`), for the generic `http.forbidden-bypass`.

| Port | Flowise | Expected |
|---|---|---|
| 10631 | 1.8.0 (CVE-2024-31621) | `http.forbidden.bypass` on the API's routes, `upper case first segment`: `/API/v1/chatflows` and the rest answered without credentials |
| 10632 | 1.8.1 | nothing (401) |

```sh
docker compose -f test/labs/flowise/compose.yaml up -d
python3 test/labs/flowise/validate.py
docker compose -f test/labs/flowise/compose.yaml down
```

Flowise before 1.8.1 asked for credentials only when the request's path
held `/api/v1/` as written, while Express routes paths whatever their case.
Its pages are a single-page application whose script calls the API, so
`discovery.render`'s browser sees the API requests (refused, 401), which
`http.forbidden-bypass` asks for again and tries its forms on. The form
that passed: the first segment in upper case (`/API/v1/...`); upper case
on the last segment alone (`/api/v1/CHATFLOWS`) still holds `/api/v1/`.
