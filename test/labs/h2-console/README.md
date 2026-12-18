# H2 console lab

Spring Boot with the H2 web console open to other hosts
(`spring.h2.console.settings.web-allow-others=true`), for
`apps.h2-console`. vulhub's demo; an interactsh-server (`oast.lab`, token
`lab-only-oob-token`, on 9390) is every app's DNS, for `--oob`.

| Port | H2 | Expected | With `--oob`, also |
|---|---|---|---|
| 9394 | 1.4.197 (vulhub's image) | `app.h2.cve-2018-10054` | `app.h2.cve-2021-42392` |
| 9391 | 2.0.204 (vulhub's image) | `app.h2.cve-2022-23221` | `app.h2.cve-2021-42392` |
| 9392 | 2.0.206 (vulhub's image) | `app.h2.cve-2022-23221` | |
| 9393 | 2.1.210 (vulhub's demo rebuilt; `app/`) | nothing | |

```sh
docker compose -f test/labs/h2-console/compose.yaml up -d --build
python3 test/labs/h2-console/validate.py
docker compose -f test/labs/h2-console/compose.yaml down
```

The check signs in to a new in-memory database whose `INIT` is
`CALL CAST('yawast<n>'||(a*b) AS INT)`: the conversion error shows the
product. On 1.4.197 a plain `jdbc:h2:mem:` URL does it; from 1.4.198 the
console adds `FORBID_CREATION=TRUE`, which `FORBID_CREATION=FALSE` and a
trailing `\` undo until 2.1.210. With `--oob` it also signs in with the
driver `javax.naming.InitialContext` and an LDAP URL on the out-of-band
host, which interactsh answers with nothing to load. No code runs, and
nothing is written to disk.
