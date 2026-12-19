# HTTP request smuggling lab

Front ends (HAProxy, nginx) in front of servers that read request bodies
differently, vulnerable and fixed releases, for validating
`http.smuggling`. Each front end has its own back end, with one worker as
gunicorn starts by default, so a request one back end waits on can't slow
another.

| Service | Port | Front end | Behind it |
|---|---|---|---|
| haproxy205-legacy | 8551 | HAProxy 2.0.5, legacy mode (CVE-2019-18277) | gunicorn 19.9 |
| haproxy2024-legacy | 8552 | HAProxy 2.0.24, legacy mode (fixed) | gunicorn 19.9 |
| haproxy2024-htx | 8553 | HAProxy 2.0.24, HTX (CVE-2021-40346) | gunicorn 19.9 |
| haproxy20-htx | 8554 | HAProxy 2.0 (latest), HTX | gunicorn 19.9 |
| haproxy30 | 8555 | HAProxy 3.0 | gunicorn 22 |
| nginx | 8556 | nginx 1.27 | gunicorn 19.9 |
| haproxy205-py | 8557 | HAProxy 2.0.5, legacy mode | Python's `http.server` (Content-Length only) |
| haproxy30-py | 8558 | HAProxy 3.0 | Python's `http.server` |
| haproxy2024-htx-py | 8559 | HAProxy 2.0.24, HTX (CVE-2021-40346) | Python's `http.server` (keeps connections open) |
| haproxy20-htx-py | 8560 | HAProxy 2.0 (latest), HTX | Python's `http.server` |

## Running it

```sh
docker compose -f test/labs/smuggling/compose.yaml up -d --build
python3 test/labs/smuggling/probe.py "$(which yawast)"
docker compose -f test/labs/smuggling/compose.yaml down
```

`probe.py` scans each front end (`recon.root`, `http.smuggling`, at
`--level dangerous`, so the CL.0 probe runs too) and compares the type and
the form of Transfer-Encoding (or the CVE) reported with
[expected.json](expected.json).

## What it showed

| Service | Found |
|---|---|
| haproxy205-legacy | CL.TE, with a vertical tab before the value |
| everything else | - |

- HAProxy 2.0.5 in legacy mode doesn't read `Transfer-Encoding:\x0bchunked`
  (or `\x0c`) as chunked and frames the request by Content-Length, while
  gunicorn 19.9 strips the vertical tab and reads chunks: the CL.TE probe
  (Content-Length 4, `1\r\nA\r\nX`) leaves gunicorn waiting for the next
  chunk, and HAProxy answers 504 after its 10-second server timeout, every
  time. The control (Content-Length 5, `0\r\n\r\n`) is answered at once.
  HAProxy 2.0.24 rejects both forms with 400.
- Every other form of the header gets the same answer from front end and
  back end, at once, on every service.
- CVE-2021-40346 (HAProxy 2.0.24 in HTX mode: a header name over 255
  characters overflows into `Content-Length`) makes the front end send the
  body while telling the server there is none. That shows only by leaving
  a request on the connection, so `http.smuggling` tries it only at
  `--level dangerous`: a POST with a 270-character `Content-Length0aaa…`
  header and a body holding a GET for a marker path (with `Connection:
  close`), then a GET for the page on the same connection. On
  haproxy2024-htx-py the second GET gets the marker path's answer (CL.0,
  certain); a 250-character name (the control) and the fixed 2.0 (400)
  don't. Behind gunicorn's sync worker (haproxy2024-htx) the server reads
  the POST with no body but closes the connection after each answer, so
  the smuggled request is dropped and nothing shows: not found there.
- HAProxy re-frames chunked bodies (it drops Content-Length and sends its
  own framing), so even a server that ignores Transfer-Encoding
  (haproxy205-py, haproxy30-py) isn't desynchronized TE.CL behind it.
- A request a back end waits on keeps a one-worker gunicorn busy until the
  front end gives up; anything sent meanwhile is slow too. Before the lab
  gave each front end its own back end, a vulnerable front end's probes
  made the others' look slow. `http.smuggling` repeats a slow probe twice,
  each time after a plain POST is answered in time again and after a
  control is, so a busy back end or someone else's load isn't reported.
- A request whose body is shorter than its Content-Length (5, with one
  byte sent) is slow behind any front end that streams bodies: it forwards
  what it has and waits with the server. So every probe's body is complete
  as the front end reads it, whichever framing it uses.
