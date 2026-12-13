# Directus: an authenticated scan of a bearer-token single-page app

[Directus](https://github.com/directus/directus) 10.8 (Node.js; a REST
and GraphQL API, and an admin, a Vue single-page app at `/admin/`, that
signs its API requests with a short-lived bearer token it refreshes with a
cookie), on SQLite, for an authenticated scan as its administrator. Its
tokens are set to expire every two minutes (`ACCESS_TOKEN_TTL`, 15 by
default), so a scan must notice and sign in again many times.

```sh
docker compose -f test/labs/directus/compose.yaml up -d
python3 test/labs/directus/setup.py           # an articles collection, an Editor role and user
python3 test/labs/directus/snapshot.py > before.txt
YAWAST_LOGIN_PASSWORD=Scan-pass-12345 yawast scan http://127.0.0.1:8995/ --level intrusive \
  --enable inject.dom.browser --login-user scan@example.com --login-url http://127.0.0.1:8995/admin/login
python3 test/labs/directus/snapshot.py > after.txt && diff before.txt after.txt
docker compose -f test/labs/directus/compose.yaml down -v
```

Accounts: `scan@example.com` / `Scan-pass-12345` (administrator) and
`editor@example.com` / `Editor-pass-12345` (Editor). Directus refuses
`.test` addresses. `snapshot.py` prints the schema, roles, permissions,
users, settings, flows, webhooks, presets, dashboards, items, and files:
a scan may add items, files, and presets (the admin saves its views); it
may change or delete nothing.

### Two-factor sign-in

`enroll_totp.py` turns on TOTP for the administrator through Directus's API
(the Editor role may not change its own) and prints the secret:

```sh
DIRECTUS_TOTP=$(python3 test/labs/directus/enroll_totp.py)
cat > totp.yaml <<'YAML'
target: http://127.0.0.1:8995/
auth:
  accounts:
    - name: admin
      form: {user: scan@example.com, password: Scan-pass-12345, url: /admin/login, totp: {env: DIRECTUS_TOTP}}
YAML
yawast scan --config totp.yaml
```

Directus's single-page sign-in answers 401 until the code is given, then
shows a code input in the same form, beside the email and password it
keeps. The scan signed in (`second_factor: totp`, with the app's bearer
token captured). When the 2-minute token expired, it signed in again with a
fresh code.

## Results

As of yawast 0.16.0 in development: about 5 minutes, 27,000 requests.
Directus validates what it's sent; the findings are GraphQL introspection,
the admin's `unsafe-eval`, SQLite's errors shown in 500 responses (its
`sort`, `aggregate`, and `groupBy` name columns, and an unknown one shows
the statement), and no security.txt. Nothing was changed.

What the lab found and fixed (see the changelog):

- **28 SQL injections that weren't.** A quote in a column name (`sort`,
  quoted as an identifier by Knex) is an unknown column, as letters are:
  error-based SQL injection now sends letters too, and an unknown column
  they get as well isn't injection. `http.errors.detailed` reports those
  errors instead (it leaves probes' database errors to SQL injection), and
  recognizes Node's sqlite3 errors.
- **An expired token, sent 7,600 times.** The session guard suspected a
  lost session only on a 401 where its own client had been answered
  before; a single-page app's API answered its browser. A 401 anywhere is
  now checked at the session's check URL (`users/me`). The limit on signing
  in again is 10 times a minute, not 10 a scan.
- **And then the stale token still won.** Requests the app's scripts made,
  tested as points, kept the bearer token the browser held then, over the
  session's: the session's current token replaces one of the same scheme.
- **A roles page held as destructive**: a "Cancel" link (with its icon's
  name) back to the list. A link's Cancel, Back, Clear, or Reset isn't
  judged by its label.

Coverage limit: rendering stops at 150 pages (10 more admin routes were
found).
