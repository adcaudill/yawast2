# Spring Data Commons lab

vulhub's Spring Data web example (MIT; `base/spring/spring-data-commons`: a
user registration form bound to a projected payload), built from `app/`,
for the generic `inject.el` (in `inject.ssti`).

| Port | Spring Data Commons | Expected |
|---|---|---|
| 10852 | 2.0.5 | `inject.el` (technique `property-path delay`) on `username`, `password`, `repeatedPassword` (CVE-2018-1273) |
| 10853 | 2.0.6 | nothing |

```sh
docker compose -f test/labs/spring-data-commons/compose.yaml up -d --build
python3 test/labs/spring-data-commons/validate.py
docker compose -f test/labs/spring-data-commons/compose.yaml down
```

Spring Data binds a form to a projection by property path, and before
2.0.6 evaluated a path's index as SpEL. The check (at `--level
intrusive`, Java sites) sends each field under its name with an index
calling `Thread.sleep(n)`, reached as
`#this.getClass().forName('java.lang.Thread').sleep(n)` (type references,
`T(...)`, aren't resolved there), timed against controls. The validator
passes `--assume java`: with only these checks the scan doesn't see Java
(a full scan does).
