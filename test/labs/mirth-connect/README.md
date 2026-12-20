# Mirth Connect lab

NextGen Mirth Connect from its official images, its API over HTTPS on
8443 (a self-signed certificate), for `apps.mirth-connect`
(CVE-2023-43208).

| Port | Mirth Connect | Expected |
|---|---|---|
| 10897 | 4.4.0 | `app.mirth.cve-2023-43208` |
| 10898 | 4.4.1 | nothing |

```sh
docker compose -f test/labs/mirth-connect/compose.yaml up -d
python3 test/labs/mirth-connect/validate.py
docker compose -f test/labs/mirth-connect/compose.yaml down
```

Mirth's API parses a request's XML body with XStream before it asks for a
login (it wants `X-Requested-With: OpenAPI`, against CSRF). 4.4.0's
denylist (the fix for CVE-2023-37679) lets commons-collections'
transformers through, and the public exploit chains them to run a
command. The check posts `/api/users` commons-collections4's
`ConstantTransformer` alone (it holds a string and does nothing) and a
class that doesn't exist: 4.4.0 parses the transformer and asks for a
login (401) where the missing class fails (500); 4.4.1's allowlist refuses
both (500). The version comes from `/api/server/version`, which Mirth
answers without a login.
