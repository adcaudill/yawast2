# mini_httpd lab

mini_httpd in virtual host mode (`-v`), built from `app/` (vulhub's
recipe, MIT; on Debian 12), for the generic `http.static-traversal`.

| Port | mini_httpd | Expected |
|---|---|---|
| 10839 | 1.29 | `http.static-traversal` (technique `empty-host`; CVE-2018-18778) |
| 10840 | 1.30 | nothing (400) |

```sh
docker compose -f test/labs/mini-httpd/compose.yaml up -d --build
python3 test/labs/mini-httpd/validate.py
docker compose -f test/labs/mini-httpd/compose.yaml down
```

In virtual host mode mini_httpd opens `<host>/<path>` under its root;
with an empty `Host` header that's `/<path>`, an absolute path. The check
sends `GET /etc/passwd` with `Host:` empty, written by hand (Go's client
won't send an empty Host). Other servers that join the host name to the
path the same way are found by the same request.
