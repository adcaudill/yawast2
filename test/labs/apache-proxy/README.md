# Apache httpd mod_proxy SSRF lab

Apache httpd as a reverse proxy in front of a small backend, for validating
`apps.apache.proxy-ssrf` (CVE-2021-40438): on a proxied path, a query of
`unix:`, a long socket path, `|`, and a URL makes 2.4.48 fetch that URL
instead of its backend.

| Service | Port | httpd | Proxy |
|---|---|---|---|
| proxy-2448 | 8987 | 2.4.48 | `ProxyPass /` (the whole site) |
| proxy-2448-api | 8988 | 2.4.48 | `ProxyPass /api/` only; Apache serves `/` itself |
| proxy-2449 | 8989 | 2.4.49 (fixed) | `ProxyPass /` |
| static-2448 | 8990 | 2.4.48 | none |

The backend (nginx, not published) serves `/` and `/api/status`, and 404
for anything else. Each Apache listens inside on the port it's published
on, so it reaches itself at `http://localhost:PORT/`, as a server reaches
its own public name: scan it as `localhost`.

## Running it

```sh
docker compose -f test/labs/apache-proxy/compose.yaml up -d --build
python3 test/labs/apache-proxy/probe.py "$(which yawast)"
docker compose -f test/labs/apache-proxy/compose.yaml down
```

`probe.py` scans each service twice (the connection pool cold, then
warm), then sends 180 ordinary requests to each of its pages (sequential
and concurrent) and counts wrong answers: the probe must leave the site
working for other visitors. It exits non-zero when anything differs from
[expected.json](expected.json).

## What it showed

| service | found | visitors' wrong answers |
|---|---|---|
| proxy-2448 | `/` answered as `/api/status` | 0 |
| proxy-2448-api | `/api/status` answered as `/api/yw…` (a path that doesn't exist: the backend's 404) | 0 |
| proxy-2449 | - | 0 |
| static-2448 | - | 0 |

**Why the check doesn't use the published proofs of concept.** They name
a third party (`|http://example.com/`). That works here, but Apache keeps
the connection it opened in its pool for later requests: after one such
probe, most ordinary requests to proxy-2448 got 403s from example.com's
servers instead of the site, still 20 seconds later. A short socket path
(`unix:AAAA|...`) is worse: Apache takes it as a socket, caches it, and
later requests fail with 502 or 503.

So the check sends only a socket path of 4,096 characters (past
`PATH_MAX` once joined to Apache's runtime directory, so the socket is
dropped), and names a page of the site itself:

- With no pooled connection, Apache connects to the site, which proxies
  the page again: visitors' later requests on that connection take an extra
  hop and get the right pages.
- With one (a warm pool), Apache reuses it and only the path changes: the
  backend answers for the path named. So the page named must answer the
  same either way: another page in the proxied section, or a path that
  doesn't exist there (the backend's 404). On proxy-2448-api, `/` would
  have been the wrong choice: Apache serves it, the backend doesn't.

A same-length `unyx:` control must answer with the page itself. After two
scans of each service, every ordinary request was answered correctly, and
Apache logged no proxy errors.
