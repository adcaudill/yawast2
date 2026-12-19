# Jupyter Notebook redirect lab

Jupyter Notebook (no token or password), to validate the generic
`inject.redirect` against CVE-2020-26215: the handler that strips a
trailing slash redirects `//<host>/` to `//<host>`, which browsers follow
to that host.

| Port | Notebook | Expected |
|---|---|---|
| 10331 | 6.1.4 | `inject.redirect.open` on the path, certain |
| 10332 | 6.1.5 (fixed: leading slashes stripped too, `/<host>`) | nothing |

The check's path probe tried only `//<host>` (redirected to `//<host>/`,
Django's CVE-2018-14574); it gained `//<host>/` for this.

```sh
docker compose -f test/labs/jupyter-redirect/compose.yaml up -d
python3 test/labs/jupyter-redirect/validate.py
docker compose -f test/labs/jupyter-redirect/compose.yaml down
```
