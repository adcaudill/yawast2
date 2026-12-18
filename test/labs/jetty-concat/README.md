# Jetty ConcatServlet lab

Eclipse Jetty serving an app whose static files Jetty's `ConcatServlet`
joins at `/static` (as vulhub's lab), for `apps.jetty-concat`
(CVE-2021-28169): it decodes the files twice, so `?/%2557EB-INF/web.xml`
slips past its WEB-INF check.

| Port | Jetty | Expected |
|---|---|---|
| 10051 | 9.4.40 (vulhub's image, servlets module on) | `app.jetty.cve-2021-28169` |
| 10052 | 9.4.43 (the official image, servlets module added at start) | nothing; its version rules the check out |

```sh
docker compose -f test/labs/jetty-concat/compose.yaml up -d
python3 test/labs/jetty-concat/validate.py
docker compose -f test/labs/jetty-concat/compose.yaml down
```

The check takes the concatenation URLs the pages link (`/static?/css/a.css&/css/b.css`),
confirms `?/WEB-INF/web.xml` is refused, then asks for
`?/%2557EB-INF/web.xml`. It reads the lab's own descriptor.
