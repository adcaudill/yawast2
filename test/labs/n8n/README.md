# n8n lab

n8n with vulhub's form workflow (a file upload the workflow returns),
for `apps.n8n-form` (CVE-2026-21858, "Ni8mare"): a form webhook takes a
JSON body's files as uploads, so a file entry's `filepath` reads any
file.

| Port | n8n | Expected |
|---|---|---|
| 10111 | 1.65.0 (vulhub's image) | `app.n8n.cve-2026-21858` |
| 10112 | 1.121.0 (the official image with vulhub's setup; `app/`) | nothing |

Each makes an owner and activates the workflow at
`/form/vulnerable-form` on first start (`docker-entrypoint.sh`, vulhub's
with lab credentials). The scans start at the form: a form's path is
the workflow's own.

```sh
docker compose -f test/labs/n8n/compose.yaml up -d --build
python3 test/labs/n8n/validate.py
docker compose -f test/labs/n8n/compose.yaml down
```

The proof shows only where the workflow returns its upload, as this one
does; a workflow that doesn't still reads the file, unseen.
