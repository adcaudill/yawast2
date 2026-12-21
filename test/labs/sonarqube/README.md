# SonarQube lab

SonarQube Community Edition from the official images (amd64 only:
emulated on Apple silicon, so they take several minutes to start), for
`apps.sonarqube` (CVE-2020-27986).

| Port | SonarQube | Expected |
|---|---|---|
| 10768 | 8.4.2 | `app.sonarqube.cve-2020-27986` (certain) |
| 10769 | 8.6.0 | nothing (401: forced authentication, the new default) |

```sh
docker compose -f test/labs/sonarqube/compose.yaml up -d
python3 test/labs/sonarqube/validate.py
docker compose -f test/labs/sonarqube/compose.yaml down
```

Before 8.6, SonarQube didn't require signing in by default, and
`/api/settings/values` listed the settings to anyone, credentials
included (SMTP, Subversion, the DevOps platforms' integrations) where
they're set: the lab's are empty, so the finding names none. The check
recognizes SonarQube by `/api/system/status` (its version and state).
