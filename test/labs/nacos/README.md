# Nacos lab

Alibaba Nacos for `apps.nacos`.

| Port | Nacos | Expected |
|---|---|---|
| 9921 | 1.4.0 (vulhub's image), authentication on (`application-auth.properties`: vulhub's configuration with `nacos.core.auth.enabled=true`; the image ignores `NACOS_AUTH_ENABLE`) | `app.nacos.cve-2021-29441`: the role list refused without credentials, served with `User-Agent: Nacos-Server`; `app.nacos.cve-2021-29442`: the Derby console's SELECT |
| 9922 | 1.4.1 (the official image), authentication on | nothing |
| 9923 | 1.4.0, authentication off (Nacos's default before 2.2.2) | `app.nacos.unauthenticated`; `app.nacos.cve-2021-29442` |

```sh
docker compose -f test/labs/nacos/compose.yaml up -d
python3 test/labs/nacos/validate.py   # targets /nacos/
docker compose -f test/labs/nacos/compose.yaml down
```

The check reads `/nacos/v1/auth/roles` (role names and the users holding
them; no passwords), with and without the User-Agent, and asks
`/nacos/v1/cs/ops/derby` for `select a*b from sysibm.sysdummy1` (read
only). GET requests only.
