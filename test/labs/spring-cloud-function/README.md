# Spring Cloud Function lab

A minimal Spring Cloud Function app (WebFlux, one function: `uppercase`),
built at 3.2.2 and 3.2.3, for `apps.spring-cloud-function`
(CVE-2022-22963): the `spring.cloud.function.routing-expression` header is
evaluated as SpEL with a full context, so type references reach any class.

| Port | Spring Cloud Function | Expected |
|---|---|---|
| 9881 | 3.2.2 | `app.spring-cloud-function.cve-2022-22963` with `--oob`, or at intrusive |
| 9882 | 3.2.3 | nothing |
| 9880 | interactsh-server (API), answering `*.oast.lab` for the apps | token `lab-only-oob-token` |

```sh
docker compose -f test/labs/spring-cloud-function/compose.yaml up -d --build   # Maven builds take a few minutes
python3 test/labs/spring-cloud-function/validate.py
docker compose -f test/labs/spring-cloud-function/compose.yaml down
```

3.2.3 still evaluates the header, in a restricted context: strings and
arithmetic work (`'upper'+'case'` routes to `uppercase` on both), type
references don't. So the check uses a type reference: with `--oob`,
`T(java.net.InetAddress).getByName(<callback host>)`, a DNS lookup made
from Java; at intrusive, `T(java.lang.Thread).sleep`, timed. Spring Cloud
Function looks the header up by its exact (lowercase) name.
