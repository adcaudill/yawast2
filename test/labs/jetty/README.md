# Jetty lab

Eclipse Jetty for `apps.jetty-webinf`: WEB-INF served through encoded dot
segments. Each serves `webapp/` as its root application.

| Port | Jetty | Expected |
|---|---|---|
| 9721 | 9.4.37 (vulhub's image) | `app.jetty.cve-2021-28164` (`/%2e/WEB-INF/web.xml`) and `app.jetty.cve-2021-34429` (`%u002e`, `.%00`) |
| 9722 | 9.4.40 (vulhub's image) | `app.jetty.cve-2021-34429` only |
| 9723 | 9.4.43 (the official image) | nothing; its version rules the check out |

```sh
docker compose -f test/labs/jetty/compose.yaml up -d
python3 test/labs/jetty/validate.py
docker compose -f test/labs/jetty/compose.yaml down
```

The check sends the paths as written (Go's URL parser rejects `%u002e`),
after confirming `/WEB-INF/web.xml` itself is refused. It reads the lab's
own descriptor and nothing else.
