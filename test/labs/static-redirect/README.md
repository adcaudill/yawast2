# Directory redirect lab

Servers whose redirect for a directory asked for without its slash writes
the path as it was asked for, for the generic `inject.redirect`:
`//<host>/%2e%2e/<dir>` (or `//<host>/%2e%2e`, the root) resolves to the
directory, and the redirect adding the slash keeps `//<host>`, which the
browser takes for another site.

| Port | Server | Expected |
|---|---|---|
| 10401 | Tomcat 9.0.11 (CVE-2018-11784; the official image) | `inject.redirect.open` in the path, from a directory of its pages |
| 10402 | Tomcat 9.0.12 | nothing |
| 10403 | serve-static 1.7.1 (CVE-2015-1164; `express/`) | `inject.redirect.open` in the path |
| 10404 | serve-static 1.7.2 | nothing |
| 10405 | aiohttp 3.7.3 with `normalize_path_middleware` (CVE-2021-21330; `aiohttp/`) | `inject.redirect.open` in the path |
| 10406 | aiohttp 3.7.4 | nothing |
| 10407 | fastify-static 4.2.3 with `redirect: true` (CVE-2021-22963; `fastify/`) | `inject.redirect.open` in the path |
| 10408 | fastify-static 4.2.4 | nothing |
| 10409 | Python 3.10.5's `http.server` (CVE-2021-28861; `python-http/`) | `inject.redirect.open` in the path |
| 10410 | Python 3.10.6's | nothing |
| 10413 | Koa 2.16.1 (CVE-2025-8129; `koa/`, a language switch with `ctx.redirect('back')`) | `inject.redirect.open` through `Referer: https://<host>/` |
| 10414 | Koa 2.16.2 (CVE-2025-62595, the fix's bypass) | `inject.redirect.open` through `Referer: //<host>/` |
| 10415 | Koa 2.16.3 | nothing |

```sh
docker compose -f test/labs/static-redirect/compose.yaml up -d --build
python3 test/labs/static-redirect/validate.py
docker compose -f test/labs/static-redirect/compose.yaml down
```

The apps are each library as its documentation uses it, serving a small
site. Koa's isn't a directory redirect: `inject.redirect` resends the
redirects the scan saw with a `Referer` naming a marker host (a URL, then
`//host/`), and Koa's redirect back took it as given before 2.16.2, and
2.16.2's check passed the protocol-relative form. Tomcat redirects only inside a webapp (its default servlet; the
context root is the mapper's, which isn't affected), so the check asks
under the directories of the pages it crawled (`/examples/...`). aiohttp
3.7.3 is found by the plain `//<host>` already (its middleware adds the
slash to that too).

Werkzeug before 0.11.11 (CVE-2020-28724) was tried: its development
server answers `//<host>/docs` as `/docs` on 0.11.10 and 0.11.11 alike, so
the lab couldn't show it.

Tornado's StaticFileHandler (CVE-2023-28370) was tried and isn't here: its
route takes the path after the first slash as a file path, so
`//<host>/...` is an absolute path outside the root (403), and the redirect
needs the server's own directory in the URL.
