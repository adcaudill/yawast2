# Mealie: an authenticated scan of a Python (FastAPI) and Nuxt app

[Mealie](https://github.com/mealie-recipes/mealie) 1.12 (Python and
FastAPI behind a Nuxt (Vue) single-page app; JWT sessions, OpenAPI at
`/openapi.json`, recipes imported from URLs), on SQLite, for an
authenticated scan as its administrator.

```sh
docker compose -f test/labs/mealie/compose.yaml up -d
python3 test/labs/mealie/setup.py            # the admin, alice, recipes, a tag
python3 test/labs/mealie/snapshot.py > before.txt
YAWAST_LOGIN_PASSWORD=Scan-pass-12345 yawast scan http://127.0.0.1:9001/ --level intrusive \
  --enable inject.dom.browser --login-user scan@example.com --login-url http://127.0.0.1:9001/login \
  --trace trace.jsonl
python3 test/labs/mealie/snapshot.py > after.txt && diff before.txt after.txt
docker compose -f test/labs/mealie/compose.yaml down -v
```

Accounts: `scan@example.com` / `Scan-pass-12345` (administrator, from
Mealie's default `changeme@example.com`) and `alice@example.com` /
`Alice-pass-12345`. `snapshot.py` prints users, groups, the group's
preferences, webhooks and notifiers, API tokens, backups, recipes, and
content counts. Under a scan's load Mealie's SQLite can be locked, and a
snapshot fail with a 500; take it again.

## Results

What the lab found and fixed (see the changelog). Mealie is fragile under
a scan, and the lab is a test of the scan's restraint as much as anything:

- **The scan took Mealie down.** Its bulk import from URLs
  (`POST /api/recipes/create-url/bulk`) started a background job per
  request, each holding a database connection while fetching the scan's
  values, until none was left. URL imports, scrapers, and copies
  (`duplicate`: the next scan had it copying recipes' assets until it held
  947,117) are held now, as are event notifiers and anything other than a
  GET to an `/admin/` path (its admin API created groups).
- **The scan waited on a dead target for twenty minutes.** A target that
  stops responding is noticed now: requests aren't sent while it's down,
  it's asked again every 30 seconds, and the report says when it stopped.
- **Records without end.** Every injection request to a create endpoint
  made a record, and Mealie's relate to one another (each shopping list
  gets every label), so its tables grew by the product. `--max-records`
  limits the records made through one endpoint, uploads included.
- **Finding out what happened** took the server's logs: `--trace` writes
  every request (its check, the input tested, its outcome, and why one
  wasn't sent), and `--debug` logs the scan's progress every minute.

Mealie 1.12 has no injection a scan found; the findings are its bundled
libraries, missing headers, and its API description.
