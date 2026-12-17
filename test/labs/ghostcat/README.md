# Tomcat AJP (Ghostcat) lab

Apache Tomcat from vulhub's images, for `apps.tomcat.ghostcat`
(CVE-2020-1938): AJP trusts the include attributes its client sends, so
the default servlet includes any file under the web application.

| Port | Tomcat | Expected |
|---|---|---|
| 9871 (HTTP), 8009 (AJP) | 9.0.30, AJP on (as it shipped) | `app.tomcat.cve-2020-1938`: `/WEB-INF/web.xml` through AJP |
| 9872 (HTTP) | 9.0.97, AJP off (as it ships since 9.0.31) | ruled out by its version |

```sh
docker compose -f test/labs/ghostcat/compose.yaml up -d
python3 test/labs/ghostcat/validate.py
docker compose -f test/labs/ghostcat/compose.yaml down
```

The check connects to port 8009 on the target's host, so only one
instance on a host can offer AJP: both are on 127.0.0.1, and 8009 is
9.0.30's. 9.0.97 is checked by its version (selected by pattern, as a
full scan selects it); named exactly, the check would test the host's AJP,
which is 9.0.30's. A refusing AJP connector is unit-tested
(`checks/apps/ghostcat_test.go`). The check reads one file; nothing runs.
