# ColdFusion lab

Adobe ColdFusion 2021 from Adobe's images, for `apps.coldfusion`.

| Port | ColdFusion | Expected |
|---|---|---|
| 10834 | 2021 Update 5 | `app.coldfusion.cve-2023-26360` |
| 10835 | 2021 Update 6 | nothing |

```sh
docker compose -f test/labs/coldfusion/compose.yaml up -d   # a few minutes: each restarts once while it sets up
python3 test/labs/coldfusion/validate.py
docker compose -f test/labs/coldfusion/compose.yaml down
```

The check posts the CKEditor file manager's CFC
(`/cf_scripts/scripts/ajax/ckeditor/plugins/filemanager/iedit.cfc`) with
`_cfclient=true` and `_variables` naming `../../…/etc/passwd` as the
class: Update 5 includes the file and answers it. Update 6 answers
ColdFusion's error page. The compose file accepts Adobe's EULA for the
lab.

CVE-2023-29300 (WDDX `argumentCollection` calling setters, through Update
6) wasn't reproduced here: neither a JNDI lookup (`JdbcRowSetImpl` with a
data source) nor the errors told Update 6 from Update 7.
