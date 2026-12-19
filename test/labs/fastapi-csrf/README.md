# FastAPI CSRF lab

A FastAPI shop whose cart is kept by a session cookie (set with the page)
and added to by the page's script with a JSON request, for the generic
`http.csrf-validation` (CVE-2021-32677).

| Port | FastAPI | Expected |
|---|---|---|
| 10728 | 0.65.1 | `http.csrf.json-as-text` on `/api/cart` |
| 10729 | 0.65.2 | nothing (text/plain: 422) |

```sh
docker compose -f test/labs/fastapi-csrf/compose.yaml up -d --build
python3 test/labs/fastapi-csrf/validate.py
docker compose -f test/labs/fastapi-csrf/compose.yaml down
```

Before 0.65.2 FastAPI read a request's body as JSON whatever its
`Content-Type`, so a form on another site (`enctype="text/plain"`, which
needs no preflight) could send the JSON an API relies on a preflight to
keep out. The page is an application shell (its script, `/app.js`, draws
it and posts to the cart), so the default `--render auto` renders it and
records the request with its cookie. The check replays it as sent (twice),
without the cookie (401: the cookie matters), and as `text/plain` from
another site's Origin: 0.65.1 answers that as it answers the JSON; 0.65.2
answers 422. Each replay adds an apple to the scan's own cart.
