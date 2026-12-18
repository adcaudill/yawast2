# OFBiz ProgramExport lab

Apache OFBiz for `apps.ofbiz-programexport` (CVE-2024-38856): webtools'
main page, which needs no login, renders a view named after it
(`/webtools/control/main/ProgramExport`), and ProgramExport runs Groovy.

CVE-2024-32113 (before 18.12.13: `forgotPassword;/ProgramExport`) and
CVE-2024-36104 (before 18.12.14: `forgotPassword/%2e/%2e/ProgramExport`)
reach the same view, and on every release before 18.12.15 any of these
paths does: a server with either also has CVE-2024-38856, which is what
the check reports. 18.12.12 and 18.12.13 are here to show it.

| Port | OFBiz | Expected |
|---|---|---|
| 9263 | 18.12.12 (vulhub's recipe, `build/`) | `app.ofbiz.cve-2024-38856` |
| 9264 | 18.12.13 (vulhub's recipe, `build/`) | `app.ofbiz.cve-2024-38856` |
| 9261 | 18.12.14 (vulhub's image) | `app.ofbiz.cve-2024-38856` |
| 9262 | 18.12.15 (vulhub's image) | nothing |

Its own lab, beside `test/labs/ofbiz` (whose four releases all report it
too): too many OFBiz servers at once don't fit in memory. The two built
here take a while (Gradle loads OFBiz's data).

```sh
docker compose -f test/labs/ofbiz-programexport/compose.yaml up -d --build
python3 test/labs/ofbiz-programexport/validate.py
docker compose -f test/labs/ofbiz-programexport/compose.yaml down
```

The Groovy throws an exception whose message is a random marker and a
product; it runs nothing else, and avoids OFBiz's form denylist.
