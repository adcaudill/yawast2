# Apache Superset and Flask session keys lab

For `http.flask-session`: Flask session cookies signed with a key known to
be used. On Apache Superset that's CVE-2023-27524, the first step of
Metasploit's `apache_superset_cookie_sig_rce`. Whoever has the key signs a
session as the administrator.

| Port | App | Expected |
|---|---|---|
| 9811 | Superset 2.0.1, its default key (`CHANGE_ME_TO_A_COMPLEX_RANDOM_SECRET`) | `app.superset.cve-2023-27524` |
| 9812 | Superset 2.1.0, a random key | nothing |
| 9813 | Superset 4.1.1, a key from Superset's documentation | `app.superset.cve-2023-27524`: the version doesn't help |
| 9814 | a Flask app signing with `secret` | `http.flask.weak-secret` |
| 9815 | the same with a random key | nothing |

```sh
docker compose -f test/labs/superset/compose.yaml up -d --build   # Superset takes a minute
yawast scan http://127.0.0.1:9811/
python3 test/labs/superset/validate.py   # all five at once
docker compose -f test/labs/superset/compose.yaml down
```

The check verifies each Flask session cookie's signature (HMAC-SHA1, as
itsdangerous signs them) against its list of known keys: Superset's
defaults and documented examples, Flask's tutorials, and placeholders.
Nothing forged is sent. Superset's login page sets a session for every
visitor, and its root redirects to `/superset/welcome/`; the check asks for
`/login/` when the scan collected no session. Superset runs on SQLite here,
migrated on start, with no users or examples: the login page is enough.
