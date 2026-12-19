# Django SQL injection lab

vulhub's Django apps, and ours in their shape, for SQL injection CVEs, to
validate the generic `inject.sqli` against real releases.

| Port | App | Expected |
|---|---|---|
| 10231 | CVE-2022-34265, Django 4.0.5: `Trunc()`'s kind from `?date=` (PostgreSQL) | `inject.sqli` on `date` |
| 10232 | the same on 4.0.6 (fixed: vulhub's image with Django updated, `fixed/`) | nothing |
| 10233 | CVE-2021-35042, Django 3.2.4: `QuerySet.order_by()` from `?order=` (MySQL) | nothing: not found (below) |
| 10234 | the same on 3.2.5 (fixed) | nothing |
| 10235 | CVE-2020-7471, Django 3.0.2: `StringAgg`'s delimiter from `?sep=` (PostgreSQL) | `inject.sqli` (certain, error-based) on `sep` |
| 10236 | the same on 3.0.3 (fixed) | nothing |
| 10237 | `jsonfield/`, Django 2.2.3 (PostgreSQL): CVE-2022-28346 (`annotate(**{label: Count(...)})` from `?label=`) and CVE-2019-14234 (`filter(**{'data__' + attr: ...})` from `?attr=`; `values(*fields)` from `?fields=`) | `inject.sqli` (certain) on `label` (a double quote), `attr` and `fields` (a single quote) |
| 10238 | the same on 2.2.4 (CVE-2019-14234 fixed) | `inject.sqli` on `label` |
| 10239 | the same on 4.0.3 | `inject.sqli` on `label` |
| 10240 | the same on 4.0.4 (CVE-2022-28346 fixed: aliases with quotes refused) | nothing |
| 10243 | the same on 4.2.14 (SQLite; CVE-2024-42005) | nothing (below) |
| 10244 | the same on 4.2.15 | nothing |

`jsonfield/` takes names from the request, as list and report pages do: an
alias for a count (`?label=total`), a key of the model's JSON field to
filter on (`?attr=size&value=large`), and the columns to list
(`?fields=name,data__size`). Django put annotate()'s aliases in the SQL
quoted with double quotes, unescaped, before 2.2.28, 3.2.13 and 4.0.4, and
a JSON key in single quotes, unescaped, before 2.2.4 (in a filter and in
values() alike). `inject.sqli` finds each by the quote that breaks the
statement and the doubled one that doesn't.

**CVE-2024-42005 (values() on a JSON field, before 4.2.15) isn't shown:**
4.2.14 built a valid query from Django's own test of the fix
(`values('data__injected_name" from "x"; --')`), and from lone quotes, on
PostgreSQL and on SQLite: the fix adds a check that refuses such names,
but these databases didn't take the alias as SQL.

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
