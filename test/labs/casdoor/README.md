# Casdoor lab

Casdoor's all-in-one images (with their own database), for the generic
`inject.sqli` (CVE-2022-24124).

| Port | Casdoor | Expected |
|---|---|---|
| 10766 | 1.13.0 | `inject.sqli` on `/api/get-organizations` `field` (certain: error-based) |
| 10767 | 1.14.0 (fixed in 1.13.1, which has no image) | nothing |

```sh
docker compose -f test/labs/casdoor/compose.yaml up -d
python3 test/labs/casdoor/validate.py
docker compose -f test/labs/casdoor/compose.yaml down
```

The admin pages' list routes filter by a column the request names
(`field`) holding a value (`value`), and answer without signing in;
1.13.0 put the column's name into the query as given, and its error page
(Beego's, in the default dev mode) shows MariaDB's error. Nothing links to
the route (the pages are a React application that calls it once signed
in), so the product endpoints catalog names it for a page titled Casdoor.
`inject.sqli` reports it certain from a marker in the database's error.
1.14.0 ignores a column it doesn't know.
