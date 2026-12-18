# Spring on Jetty lab

vulhub's Spring Boot app on embedded Jetty, for
`apps.spring-jetty-traversal` (CVE-2025-41242): Spring's
`StringUtils.uriDecode` keeps only each character's low byte, so
`阮严灵丰丰甲来` becomes `.%u002e`, which Jetty resolves to `..`.

| Port | Spring Framework | Expected |
|---|---|---|
| 10071 | 6.1.5 (Spring Boot 3.2.4; vulhub's image) | `app.spring.cve-2025-41242` |
| 10072 | 6.2.10 (Spring Boot 3.5.5; `app/`) | nothing (400) |

6.1's fix (6.1.22) shipped only commercially, so the fixed side is the
open-source 6.2.10.

```sh
docker compose -f test/labs/spring-jetty/compose.yaml up -d --build
python3 test/labs/spring-jetty/validate.py
docker compose -f test/labs/spring-jetty/compose.yaml down
```

The check sends `/` + seven `阮严灵丰丰甲来/` + `etc/passw%64`, the UTF-8
bytes as written (browsers and curl would encode them), wherever the stack
doesn't rule out Java. One GET request.

## Generic checks

`http.static-traversal` finds 6.1.5 too, with the same segments: on Java
it climbs with them from each directory it tries, the root first.
`validate.py` expects both findings.
