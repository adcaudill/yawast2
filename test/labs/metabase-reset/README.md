# Metabase password reset lab

Metabase from its official images, on its default H2 application
database, for `apps.metabase-reset` (CVE-2026-72898).

| Port | Metabase | Expected |
|---|---|---|
| 10925 | 0.62.7 | `app.metabase.cve-2026-72898` (firm) |
| 10926 | 0.62.9 | nothing |

```sh
docker compose -f test/labs/metabase-reset/compose.yaml up -d
python3 test/labs/metabase-reset/validate.py
docker compose -f test/labs/metabase-reset/compose.yaml down
```

`POST /api/session/reset_password` passes its whole body to the
authentication providers, and `login!` merges it with the provider's
answer: when the token fails, the body's own `user-id` survives into the
user lookup (`t2/select-one ... :id user-id`), where `{"raw": "..."}` is
HoneySQL's raw clause, so its SQL runs. The fix (0.62.8 here; the
advisories differ by a release on where each line's fix lands) refuses
keys beyond the token and password.

The check doesn't send SQL. The provider chain (`with-fallback`) swallows
every exception, so an error never shows, and H2 has no sleep function
(a slow query would load the server). It sends a reset with an invalid
token and `"user-id": 1` to a Metabase whose public
`/api/session/properties` names 0.58 or later: 0.62.7 refuses only the
token ("Invalid reset token"), 0.62.9 refuses the key ("disallowed key").
Firm: a release that takes the key passes it to the lookup.
