# Langflow lab

Langflow for `apps.langflow` (CVE-2025-3248): `/api/v1/validate/code`,
without credentials, compiles the posted function definitions and runs
them, decorators included. Sign-in is required (auto login off) on both.

| Port | Langflow | Expected |
|---|---|---|
| 9431 | 1.2.0 (vulhub's image) | `app.langflow.cve-2025-3248` |
| 9432 | 1.3.0 (the official image) | nothing: its version rules the probe out (and the endpoint wants an API key) |

```sh
docker compose -f test/labs/langflow/compose.yaml up -d
python3 test/labs/langflow/validate.py
docker compose -f test/labs/langflow/compose.yaml down
```

The check reads `/api/v1/version`, then posts a function whose decorator
is `exec("raise Exception('yawast<marker>-'+str(a*b))")`: the errors
returned hold the marker and the product. Nothing else runs.
