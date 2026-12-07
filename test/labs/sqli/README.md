# SQL injection lab

Real database servers behind one deliberately injectable application, for
validating `inject.sqli`: which databases, query contexts, response styles,
and request locations it finds injection in, and which it doesn't. xenon
simulates SQL injection for the integration suite; this lab is the reference
it's measured against.

| Database | Image | Notes |
|---|---|---|
| MySQL 8.4 | `mysql:8.4` | strict mode (the default) |
| MariaDB 11.4 | `mariadb:11.4` | |
| PostgreSQL 17 | `postgres:17` | |
| SQL Server 2022 | `mcr.microsoft.com/mssql/server:2022-latest` | amd64 only: emulated on ARM hosts (Docker Desktop with Rosetta) |
| Oracle Database 23ai Free | `gvenzl/oracle-free:23-slim-faststart` | the application's own account (`lab`), not SYSTEM; statements are parsed by the server, as Java and OCI applications see them |
| SQLite 3 | in the app | |

## What's tested

Each database has the same endpoints, `/<db>/<context>/<mode>?q=...`, linked
from `/<db>/`.

**Contexts**, where the input lands in the SQL:

| Context | SQL |
|---|---|
| `int` | `WHERE id = 1` |
| `str` | `WHERE name = 'alpha'` |
| `dquote` | `WHERE name = "alpha"` (MySQL, MariaDB, SQLite, where double quotes make strings) |
| `like` | `WHERE name LIKE '%alp%'` |
| `paren` | `WHERE (id = 1)` |
| `func` | `WHERE UPPER(name) = UPPER('alpha')` |
| `in` | `WHERE id IN (1)` |
| `order` | `ORDER BY name` |
| `limit` | `LIMIT 2`, `TOP 2` (SQL Server), `FETCH FIRST 2 ROWS ONLY` (Oracle) |
| `insert` | `INSERT INTO visits (ref) VALUES ('home')` |

**Modes**, what the page shows:

| Mode | On success | On a database error |
|---|---|---|
| `error` | the rows | the error, HTML-escaped by the template |
| `json` | the rows, as JSON | the error, in a JSON field |
| `generic` | the rows | 500, "An error occurred" |
| `blind` | "Thank you" | "Thank you" (only timing can tell) |
| `safe` | parameterized (or allow-listed) twin | never reported |

**Locations**, for the `str` context with errors shown: a POST form (`/form`, and
`/form-safe`), a JSON API described by `/openapi.json` (`/api/search`), a
cookie (`/cookie`, the `sort` cookie the index sets), and a header
(`/header`, `X-Region`, which the response names in `Vary`).

## Running it

```sh
docker compose -f test/labs/sqli/compose.yaml up -d --build
python3 test/labs/sqli/probe.py "$(which yawast)"            # all databases, in parallel
python3 test/labs/sqli/probe.py "$(which yawast)" --only oracle --out /tmp/sqli
docker compose -f test/labs/sqli/compose.yaml down
```

The first start takes a few minutes (Oracle and SQL Server initialize their
databases); `probe.py` waits for each database's `/<db>/ready`. It scans each
database's part of the app on its own (crawl, OpenAPI, `inject.sqli`,
`discovery.inputs`, `--level intrusive`, `--time-delay 2s`), prints the matrix (E error-based,
B boolean-based, T time-based, - not found), and compares it with
`expected.json`, exiting non-zero on any difference: a regression, or a gap
that a change closed. Update `expected.json` when a gap closes; every gap in
it has a `gap` note saying why it's one. Six scans at once load one machine
(Oracle's delays are CPU time, and SQL Server may be emulated), so a
database whose results differ is scanned again on its own before the
difference counts. The JSON reports and `results.json`
are kept in the `--out` directory.

## Results

With the gaps the lab first found closed (yawast 0.16.0 in development):

| endpoint | mysql | mariadb | postgres | mssql | oracle | sqlite |
|---|---|---|---|---|---|---|
| int/error | E | E | E | E | E | E |
| int/json | E | E | E | E | E | E |
| int/generic | B | B | B | B | B | B |
| int/blind | T | T | T | T | T | T |
| str/error | E | E | E | E | E | E |
| str/json | E | E | E | E | E | E |
| str/generic | B | B | B | B | B | B |
| str/blind | T | T | T | T | T | T |
| dquote/error | E | E | n/a | n/a | n/a | E |
| dquote/json | E | E | n/a | n/a | n/a | E |
| dquote/generic | B | B | n/a | n/a | n/a | B |
| dquote/blind | T | T | n/a | n/a | n/a | T |
| like/error | E | E | E | E | E | E |
| like/json | E | E | E | E | E | E |
| like/generic | B | B | B | B | B | B |
| like/blind | T | T | T | T | T | T |
| paren/error | E | E | E | E | E | E |
| paren/json | E | E | E | E | E | E |
| paren/generic | B | B | B | B | B | B |
| paren/blind | T | T | T | T | T | T |
| func/error | E | E | E | E | E | E |
| func/json | E | E | E | E | E | E |
| func/generic | B | B | B | B | B | B |
| func/blind | T | T | T | T | T | T |
| in/error | E | E | E | E | E | E |
| in/json | E | E | E | E | E | E |
| in/generic | B | B | B | B | B | B |
| in/blind | T | T | T | T | T | T |
| order/error | E | E | E | E | E | E |
| order/json | E | E | E | E | E | E |
| order/generic | B | B | B | T | B | B |
| order/blind | T | T | T | T | T | T |
| limit/error | E | E | E | E | E | E |
| limit/json | E | E | E | E | E | E |
| limit/generic | - | - | B | - | B | B |
| limit/blind | - | - | T | - | T | T |
| insert/error | E | E | E | E | E | E |
| insert/json | E | E | E | E | E | E |
| insert/generic | T | T | T | T | T | T |
| insert/blind | T | T | T | T | T | T |
| form | E | E | E | E | E | E |
| api/search | E | E | E | E | E | E |
| cookie | E | E | E | E | E | E |
| header | E | E | E | E | E | E |

Every `safe` twin, and `form-safe`, is clean on every database.

What it shows:

- **Error-based** detection works in every context, on every database, in
  every location (with errors HTML-escaped or in JSON).
- **Boolean-based** works where a condition can change what the page shows:
  every WHERE context (inside `LIKE` too), `ORDER BY` (a condition that
  raises an error when false; not on SQL Server, which rejects constant
  expressions there), and `LIMIT` where it takes an expression (arithmetic
  only the database evaluates).
- **Time-based** works on every database and in every context, `INSERT`
  values included. Oracle (without grants on `DBMS_PIPE`) and SQLite have no
  sleep function: their delay is a recursive query that counts, calibrated
  on the server with one request, and confirmed with a one-second delay.
- **Cookies and headers** are tested where the application reads them:
  the site's own cookies, headers its responses vary on, and common ones
  (`X-Forwarded-For`, `Referer`, `User-Agent`, `Accept-Language`), found by
  changing each and seeing the page change. One only logged (an `INSERT` of
  the `User-Agent` with nothing shown) isn't found this way.
- **What's left** is `LIMIT` with errors hidden on MySQL, MariaDB, and SQL
  Server, where it takes only a constant (`TOP 2` without parentheses):
  injection there shows only as errors.

## Lab notes

- Oracle statements are parsed by the server first (`DBMS_SQL.PARSE`, which
  closes its cursor even when parsing fails), then run, so pages show the
  server's ORA- errors: python-oracledb's thin driver would otherwise reject
  bad quoting itself (DPY-2041), which no Java or OCI application shows.
- Oracle connections are pooled, and every cursor is closed, even when a
  statement fails. Oracle's listener refuses connections opened as fast as a
  scan sends requests (ORA-12516), and a ref cursor opened on bad SQL leaks,
  until a pooled session reaches ORA-01000. Either one makes every page an
  error mid-scan, which hides injection without any sign of it in the report:
  if Oracle's results drop, check `/oracle/ready` first.
- python-tds formats statements even without parameters, so `%` is escaped
  for SQL Server.
