# st lab

st, the Node.js static file server (`st/`, as its README mounts it), for
the generic `http.static-traversal`.

| Port | st | Expected |
|---|---|---|
| 10423 | 0.2.4 (CVE-2014-3744: `%2e%2e` and `%2f` climb out) | `http.static-traversal` (certain), `encoded-slash` |
| 10424 | 0.2.5 (the CVE's fix) | `http.static-traversal` (certain), `backslash`: `..%5c` still climbs |
| 10425 | 1.2.2 | nothing |

```sh
docker compose -f test/labs/node-static/compose.yaml up -d --build
python3 test/labs/node-static/validate.py
docker compose -f test/labs/node-static/compose.yaml down
```

0.2.5 fixed encoded slashes and dots but still reads `/etc/passwd`
through encoded backslashes; no CVE names that, and 1.x refuses both.
`serve` before 6.4.9 (CVE-2018-3712) was tried and isn't here: its flaw
lists directories outside the root, and it refused to serve `/etc/passwd`.
