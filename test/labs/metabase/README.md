# Metabase lab

For `apps.metabase` (CVE-2023-38646): after setup, Metabase still shows
its setup token in `/api/session/properties`, and `/api/setup/validate`
still accepts it (with an H2 connection string, code execution).

| Port | Metabase | Expected |
|---|---|---|
| 9991 | 0.46.6 (vulhub's image) | `app.metabase.cve-2023-38646` |
| 9992 | 0.46.6.1 (the official image) | nothing ("Instance already initialized") |

```sh
docker compose -f test/labs/metabase/compose.yaml up -d
python3 test/labs/metabase/validate.py   # completes setup first
docker compose -f test/labs/metabase/compose.yaml down
```

The fixed release still shows the token too; what changed is that
`/api/setup/validate` refuses once set up. So the check asks it to test a
PostgreSQL connection to 127.0.0.1, port 1, with the token: "couldn't
connect" means it was accepted and tried. Nothing listens there, and no H2
string is sent.
