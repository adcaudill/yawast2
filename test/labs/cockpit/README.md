# Cockpit CMS lab

Cockpit CMS from the official images (SQLite storage; the first visit to
`/install/` creates the default admin, which the validator's scan does
through the crawl), for `apps.cockpit` (CVE-2020-35847).

| Port | Cockpit | Expected |
|---|---|---|
| 10778 | 0.11.0 | `app.cockpit.cve-2020-35847` (certain) |
| 10779 | 0.11.2 | nothing ("Function should be callable") |

```sh
docker compose -f test/labs/cockpit/compose.yaml up -d
curl -s -o /dev/null http://127.0.0.1:10778/install/; curl -s -o /dev/null http://127.0.0.1:10779/install/
python3 test/labs/cockpit/validate.py
docker compose -f test/labs/cockpit/compose.yaml down
```

The password reset route (`/auth/requestreset`) passes the `user` it's
sent to MongoLite as a query, operators included. `$func` calls a PHP
function on each user's name: `{"user": {"$func": "var_dump"}}` prints
`string(5) "admin"` on 0.11.0; 0.11.2 allows no function it doesn't know.
`$regex` still works on both (`^adm` finds the admin, `^zzq` doesn't), an
operator injection that only tells which names exist; the check reports
the function call, the CVE. CVE-2020-35846 is the same flaw at
`/auth/check` (it also wants the sign-in page's token).
