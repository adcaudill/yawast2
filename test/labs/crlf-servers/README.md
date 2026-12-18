# CRLF lab: application servers

Application servers that wrote header values with line breaks as the
application gave them, for the generic `inject.crlf`. Each runs a small app
that redirects to `?next=`, as sign-in pages do (the value set as the
`Location` header as given), at a vulnerable release and the fix.

| Port | Server | Expected |
|---|---|---|
| 10441 | Node.js 4.2.6 (CVE-2016-2216; `node/`, Express) | `inject.crlf` (certain), `unicode-truncation` or `unicode-truncation-crlf` |
| 10442 | Node.js 4.3.0 | nothing (500: the value refused) |
| 10443 | Puma 4.3.1 (CVE-2020-5247; `puma/`, a Rack app) | `inject.crlf` (firm), `cr` |
| 10444 | Puma 4.3.3 | nothing |
| 10445 | Gunicorn 19.4.5 (CVE-2018-1000164; `gunicorn/`, a WSGI app) | `inject.crlf` (certain), `crlf` |
| 10446 | Gunicorn 19.5.0 | nothing (400) |

```sh
docker compose -f test/labs/crlf-servers/compose.yaml up -d --build
python3 test/labs/crlf-servers/validate.py
docker compose -f test/labs/crlf-servers/compose.yaml down
```

- **Node.js 4.2** drops CR and LF from a header value but then cuts each
  character to its low byte, so U+560D U+560A become CR LF. `inject.crlf`
  sends those characters in both orders: CR LF splits the header cleanly,
  and LF CR leaves a CR at the next line's start, which Go's parser has
  taken in some runs and not others. The
  Node.js releases are nodejs.org's own builds (the `node:4.2` images can't
  be pulled: their manifests use a removed format), with Express 4.13.4;
  the app sets the header itself, as `res.redirect` would percent-encode
  the line break.
- **Puma before 4.3.3** splits a value at LF into headers of the same name
  (Rack's convention) but writes a bare CR as given. Go's HTTP client
  refuses that header block (a malformed header), so `inject.crlf` reads it
  raw: its header after a bare CR is the finding, firm, as clients and
  proxies that end a line at a lone CR read it as a header of its own.
  4.3.2 isn't on RubyGems; 4.3.3 is the fix.
- **Gunicorn before 19.5.0** writes CR LF as given; 19.5.0 refuses the
  value (400).
