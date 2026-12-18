# Django SQL injection lab

vulhub's Django apps for two SQL injection CVEs, to validate the generic
`inject.sqli` against real releases.

| Port | App | Expected |
|---|---|---|
| 10231 | CVE-2022-34265, Django 4.0.5: `Trunc()`'s kind from `?date=` (PostgreSQL) | `inject.sqli` on `date` |
| 10232 | the same on 4.0.6 (fixed: vulhub's image with Django updated, `fixed/`) | nothing |
| 10233 | CVE-2021-35042, Django 3.2.4: `QuerySet.order_by()` from `?order=` (MySQL) | nothing: not found (below) |
| 10234 | the same on 3.2.5 (fixed) | nothing |
| 10235 | CVE-2020-7471, Django 3.0.2: `StringAgg`'s delimiter from `?sep=` (PostgreSQL) | `inject.sqli` (certain, error-based) on `sep` |
| 10236 | the same on 3.0.3 (fixed) | nothing |

The apps are vulhub's (MIT), mounted from `trunc/` and `orderby/`; each
app's two releases share its database, which answers to `db` on the
app's own network. `stringagg/` is ours, in vulhub's shape (the Trunc app
with its view changed): it aggregates the logged user agents with
`StringAgg(delimiter=request.GET['sep'])`, which Django before 3.0.3 put in
the SQL as a string literal unescaped; it runs on vulhub's 4.0.5 image
with Django set to 3.0.2 or 3.0.3. A quote breaks the statement there, and
two quotes don't (error-based, certain).

**CVE-2021-35042 isn't found, by the generic check or any check.** Django
3.2.4 passes an ordering with a `.` in it to SQL without checking it as
a field, but quotes the part before the dot as a table name: the
injection works only after the model's real table (`vuln_collection.name);
...`), and nothing the site serves names it (a bad field's error lists
the fields, not the table). A quote, or any guess at the table, is
refused as an unknown field, before SQL.

CVE-2020-9402 (GIS functions' tolerance) is Oracle-only, and its vulhub
environment needs vulhub's Oracle 12c Enterprise image: not here.

```sh
docker compose -f test/labs/django-sqli/compose.yaml up -d --build
python3 test/labs/django-sqli/validate.py
docker compose -f test/labs/django-sqli/compose.yaml down
```
