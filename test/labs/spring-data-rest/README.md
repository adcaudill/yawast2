# Spring Data REST lab

vulhub's Spring Data REST example (MIT; `base/spring/spring-rest-data`: a
customers repository over REST, one customer stored), built from `app/`,
for `apps.spring-data-rest`.

| Port | Spring Data REST | Expected |
|---|---|---|
| 10854 | 2.6.6 | `app.spring-data-rest.cve-2017-8046` (firm) |
| 10855 | 2.6.9 | nothing |

```sh
docker compose -f test/labs/spring-data-rest/compose.yaml up -d --build
python3 test/labs/spring-data-rest/validate.py
docker compose -f test/labs/spring-data-rest/compose.yaml down
```

From the root's HAL links the check finds a collection and one of its
records, then PATCHes it (at `--level intrusive`) a JSON Patch `test`
operation, which compares and never writes, whose path is
`T(java.lang.Thread).sleep(n)/<a property>`: 2.6.6 evaluates the path as
SpEL and the answer is delayed as asked, timed against controls. The
customer is unchanged afterwards.
