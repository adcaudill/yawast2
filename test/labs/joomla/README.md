# Joomla lab

Joomla 4 for `apps.joomla-api` (CVE-2023-23752): the web services API
skips its access checks when a request adds `public=true`.

| Port | Joomla | Expected |
|---|---|---|
| 9401 | 4.2.7 (vulhub's image) | `app.joomla.cve-2023-23752` |
| 9402 | 4.2.8 (vulhub's image with 4.2.8 swapped in; `fixed/`) | nothing (401) |

Each installs itself on first start (with sample data) into its own
database on one MySQL 5.7, which takes a minute or two.

```sh
docker compose -f test/labs/joomla/compose.yaml up -d --build
python3 test/labs/joomla/validate.py
docker compose -f test/labs/joomla/compose.yaml down
```

The check asks for `/api/index.php/v1/config/application?public=true` and
keeps only the names of the sensitive settings it lists (`user`,
`password`, ...), never their values; `validate.py` confirms the lab's
database password is nowhere in the report.
