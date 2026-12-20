# GPUStack lab

GPUStack's server from its official images (for the machine's own
platform: the API needs no GPU), for `apps.gpustack` (CVE-2026-102895).

| Port | GPUStack | Expected |
|---|---|---|
| 10929 | 2.1.1 | `app.gpustack.cve-2026-102895` |
| 10930 | 2.2.0 | nothing |

```sh
docker compose -f test/labs/gpustack/compose.yaml up -d
python3 test/labs/gpustack/validate.py
docker compose -f test/labs/gpustack/compose.yaml down
```

Before 2.2.0, a request GPUStack takes for one from localhost is its
administrator (`force_auth_localhost` off, the default), and it takes the
client's address from `X-GPUStack-Real-IP` (or a reverse proxy on the same
host is the TCP peer). The check asks `/v2/users/me` without credentials
(401) and with `X-GPUStack-Real-IP: 127.0.0.1`: 2.1.1 answers as the admin
user, 2.2.0 refuses. `http.forbidden-bypass`'s loopback headers now carry
it too.
