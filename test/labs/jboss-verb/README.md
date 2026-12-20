# JBoss verb tampering lab

JBoss AS 6.1 (vulhub's image) with its JMX console secured two ways, for
the generic `http.forbidden-bypass` (CVE-2010-0738).

| Port | JMX console's constraint | Expected (scanning from `/`) |
|---|---|---|
| 10941 | GET and POST only (`web.xml.get-post`), as JBoss EAP 4.3 and 5.0 shipped it | `http.forbidden.bypass` on `/jmx-console/` ("HEAD method") |
| 10942 | every method, as AS 6.1 ships it | nothing |

```sh
docker compose -f test/labs/jboss-verb/compose.yaml up -d
python3 test/labs/jboss-verb/validate.py
docker compose -f test/labs/jboss-verb/compose.yaml down
```

A security constraint that names HTTP methods constrains only those:
JBoss EAP 4.3 and 5.0's JMX console named GET and POST, so HEAD reached
the console, and HEAD runs its actions (the exploit deploys a WAR that
way). The bypass check now sends refused pages a HEAD: a 2xx whose
Content-Length isn't the refusal's, where a HEAD for a sibling that
doesn't exist isn't answered so, is reported (firm). Here the GET/POST
console answers HEAD with its page's length; the default refuses it.
JBoss AS 6.1 is the lab's server for both; the vulnerable console is the
same war with EAP's constraint.
