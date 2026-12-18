# Django open redirect lab

vulhub's Django app (`CommonMiddleware`, and a catch-all pattern ending in
a slash) for `inject.redirect` (CVE-2018-14574): `//host` gets a slash
appended, and the redirect to `//host/` leaves the site.

| Port | Django | Expected |
|---|---|---|
| 9451 | 2.0.7 | `inject.redirect.open`, in the path |
| 9452 | 2.0.8 | nothing (`/%2Fhost/`) |

Both are built from `app/` on Python 3.7.3, as vulhub's: later Pythons'
`http.server`, under `runserver`, collapse a leading `//` themselves.

```sh
docker compose -f test/labs/django-redirect/compose.yaml up -d --build
python3 test/labs/django-redirect/validate.py
docker compose -f test/labs/django-redirect/compose.yaml down
```

The check asks once for `//<marker>.invalid` at the site's root; nothing
is contacted.
