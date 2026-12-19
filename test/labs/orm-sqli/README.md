# ORM SQL injection lab

ORM features that put request input in SQL as written, for the generic
`inject.sqli`: a small app using the library as list pages do (a sort or
group parameter), at a vulnerable release and the fix.

| Port | App | Expected |
|---|---|---|
| 10471 | SQLAlchemy 1.2.17 (Flask, SQLite): `order_by(request.args["sort"])`, `group_by(request.args["group"])` | `inject.sqli` (firm, boolean-based) on `sort` (CVE-2019-7164) and `group` (CVE-2019-7548) |
| 10472 | SQLAlchemy 1.3.0 | nothing (a plain string is refused: 500) |

```sh
docker compose -f test/labs/orm-sqli/compose.yaml up -d --build
python3 test/labs/orm-sqli/validate.py
docker compose -f test/labs/orm-sqli/compose.yaml down
```

Before 1.3.0 SQLAlchemy turned a plain string given to `order_by()` or
`group_by()` into SQL text; 1.3.0 accepts only column names and `text()`.
The app shows no errors (a generic 500), so the injection is found by
true and false conditions in the ORDER BY and GROUP BY.

Sequelize before 6.29.0 (CVE-2023-22578, attribute names) was tried with
`attributes` taken from `?fields=`: both 6.28.0 and 6.29.0 quote such
names as identifiers, so whatever the CVE needs isn't reached this way.
