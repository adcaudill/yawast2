# st lab

st, the Node.js static file server (`st/`, as its README mounts it), and
serve, zeit's command-line server (`serve/`, serving a directory), for the
generic `http.static-traversal`.

| Port | st | Expected |
|---|---|---|
| 10423 | 0.2.4 (CVE-2014-3744: `%2e%2e` and `%2f` climb out) | `http.static-traversal` (certain), `encoded-slash` |
| 10424 | 0.2.5 (the CVE's fix) | `http.static-traversal` (certain), `backslash`: `..%5c` still climbs |
| 10425 | 1.2.2 | nothing |
| 10426 | serve 6.4.8 (CVE-2018-3712: `%2e%2e` lists any directory) | `http.static-traversal` (firm), `encoded-dots`: the listing of `/etc/` |
| 10427 | serve 6.4.9 | nothing (400) |

```sh
docker compose -f test/labs/node-static/compose.yaml up -d --build
python3 test/labs/node-static/validate.py
docker compose -f test/labs/node-static/compose.yaml down
```

0.2.5 fixed encoded slashes and dots but still reads `/etc/passwd`
through encoded backslashes; no CVE names that, and 1.x refuses both.
serve before 6.4.9 lists directories outside its root but refuses their
files (403 for `/etc/passwd`): when a climb to `/etc/passwd` is refused,
the check asks for `/etc/` the same way, and a listing linking `passwd`,
`group` and `hosts` is the finding (firm).
