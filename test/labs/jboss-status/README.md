# JBoss status servlet lab

JBoss from vulhub's images, for `discovery.files`' `http.files.jboss-status`
(CVE-2010-1428).

| Port | JBoss | Expected |
|---|---|---|
| 10950 | AS 4.0.5 | `http.files.jboss-status` (`/status`) |
| 10951 | AS 6.1 | nothing |

```sh
docker compose -f test/labs/jboss-status/compose.yaml up -d
python3 test/labs/jboss-status/validate.py
docker compose -f test/labs/jboss-status/compose.yaml down
```

JBoss 4.x and EAP 4.2 to 5.0 deploy Tomcat's status servlet at `/status`
for anyone, even where the JMX console asks for credentials (here: the
console answers 401, `/status` 200): it lists the requests in progress,
their URLs and clients. AS 6.1 has no status servlet there (404).
