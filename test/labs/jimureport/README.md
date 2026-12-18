# JimuReport lab

JimuReport for `apps.jimureport` (CVE-2023-4450):
`/jmreport/queryFieldBySql` renders the SQL it's given as a FreeMarker
template, and `?new()` reaches any class.

| Port | JimuReport | Expected |
|---|---|---|
| 10101 | 1.6.0 (vulhub's image) | `app.jimureport.cve-2023-4450` |
| 10102 | 1.6.1 (vulhub's recipe on the 1.6.1 tag; `fixed/`, built for the host's architecture) | nothing |

Each has its own database on one MySQL 5.7 (`init.sql`); JimuReport
creates its tables on first start.

```sh
docker compose -f test/labs/jimureport/compose.yaml up -d --build
python3 test/labs/jimureport/validate.py
docker compose -f test/labs/jimureport/compose.yaml down
```

1.6.1 still evaluates FreeMarker in the SQL (`${a*b}` works there too);
what changed is that `?new()` refuses classes like `Execute` and
`ObjectConstructor`. So the check's template builds a `java.lang.String`
(a marker and a product) through `ObjectConstructor?new()`: the string
back as a field name is the proof. Nothing runs.
