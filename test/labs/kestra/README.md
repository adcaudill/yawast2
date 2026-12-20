# Kestra lab

Kestra OSS from its official images, standalone (`server local`: an H2
database, local storage), with Basic Auth on, for `apps.kestra`
(CVE-2026-49869).

| Port | Kestra | Expected |
|---|---|---|
| 10923 | 1.3.20 | `app.kestra.cve-2026-49869` |
| 10924 | 1.3.21 | nothing |

```sh
docker compose -f test/labs/kestra/compose.yaml up -d
python3 test/labs/kestra/validate.py
docker compose -f test/labs/kestra/compose.yaml down
```

Before 1.0.45 and 1.3.21, `AuthenticationFilter` lets any request whose
path ends in `/configs` through, meant for the public `/api/v1/configs`:
the exploit creates a flow named `configs` (`PUT
/api/v1/main/flows/{namespace}/configs`) and runs it (`POST
/api/v1/main/executions/{namespace}/configs`). The check reads
`/api/v1/configs` (Kestra and its version), confirms the API asks for
credentials (`/api/v1/main/flows/search` answers 401), and asks for a flow
named `configs` in a random namespace without credentials: 1.3.20's flow
API answers 404 (no such flow), 1.3.21 answers 401. No flow is created.
