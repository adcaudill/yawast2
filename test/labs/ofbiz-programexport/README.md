# OFBiz ProgramExport lab

Apache OFBiz for `apps.ofbiz-programexport` (CVE-2024-38856): webtools'
main page, which needs no login, renders a view named after it
(`/webtools/control/main/ProgramExport`), and ProgramExport runs Groovy.

| Port | OFBiz | Expected |
|---|---|---|
| 9261 | 18.12.14 (vulhub's image) | `app.ofbiz.cve-2024-38856` |
| 9262 | 18.12.15 (vulhub's image) | nothing |

Its own lab, beside `test/labs/ofbiz` (whose four releases all report it
too): six OFBiz servers at once don't fit a CI runner's memory.

```sh
docker compose -f test/labs/ofbiz-programexport/compose.yaml up -d
python3 test/labs/ofbiz-programexport/validate.py
docker compose -f test/labs/ofbiz-programexport/compose.yaml down
```

The Groovy throws an exception whose message is a random marker and a
product; it runs nothing else, and avoids OFBiz's form denylist.
