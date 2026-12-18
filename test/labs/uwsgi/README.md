# uWSGI lab

uWSGI with its PHP plugin, for `apps.encoded-traversal`
(CVE-2018-7490): before 2.0.17, `..%2f` climbs out of `DOCUMENT_ROOT`.

| Port | uWSGI | Expected |
|---|---|---|
| 9751 | 2.0.16 (vulhub's image) | `app.encoded-slash-traversal` |
| 9752 | 2.0.17 (built from `app/`: vulhub's build and configuration, Debian stretch from the archive) | nothing (403) |

```sh
docker compose -f test/labs/uwsgi/compose.yaml up -d --build
python3 test/labs/uwsgi/validate.py
docker compose -f test/labs/uwsgi/compose.yaml down
```

uWSGI names itself in no header, so the check runs on every site and
reports the flaw, not the product: two GET requests from the root
(`/etc/passwd` and `win.ini` through eight `..%2f`), sent as written.
