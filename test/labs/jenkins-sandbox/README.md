# Jenkins sandbox lab

vulhub's Jenkins 2.138 (MIT; its plugins installed, security off) with
the Script Security and Pipeline: Groovy plugins replaced at three sets of
versions, built from `app/`, for `apps.jenkins-sandbox`.

| Port | script-security / workflow-cps | Expected |
|---|---|---|
| 10883 | 1.48 / 2.56 | `app.jenkins.cve-2019-1003029`, `app.jenkins.cve-2019-1003000` |
| 10884 | 1.53 / 2.56 | `app.jenkins.cve-2019-1003029` |
| 10885 | 1.54 / 2.64 | nothing |

```sh
docker compose -f test/labs/jenkins-sandbox/compose.yaml up -d --build
python3 test/labs/jenkins-sandbox/validate.py
docker compose -f test/labs/jenkins-sandbox/compose.yaml down
```

Script Security's `checkScript` builds the classes of the script it
checks outside the sandbox, so a class's constructor runs. The check
defines one whose constructor calls `Thread.sleep(n)` and times the
answer (controls, the delay doubled). 1.50 refused the check by GET
(CVE-2019-1003000 is the GET form); 1.54 stopped running constructors
(CVE-2019-1003029). The check tries the route directly and, refused,
through `/securityRealm/user/admin/` (CVE-2018-1000861's path past the
login, on cores before 2.154).

Pipeline: Groovy's `checkScriptCompile` (CVE-2019-1003030) didn't run a
constructor or an `@ASTTest` here (the `@Library` transform fails first,
with `workflow-cps-global-lib` not loaded), so it isn't checked. The
plugins are fetched in a current image, as the old one's certificates
can't verify the update site.
