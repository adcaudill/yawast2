# Spring Security OAuth lab

Spring Security OAuth's authorization endpoint (vulhub's demo; basic
authentication admin / admin), to validate the generic `inject.ssti`
against CVE-2016-4977: the whitelabel error page for a bad request
evaluates `${...}` in the request's values (SpEL).

| Port | spring-security-oauth2 | Expected |
|---|---|---|
| 10301 | 2.0.8 (vulhub's image) | `inject.ssti` on `response_type` and `redirect_uri`, certain |
| 10302 | 2.0.10 (fixed: vulhub's demo rebuilt, `fixed/`) | nothing |

The scans start at
`oauth/authorize?response_type=code&client_id=acme&scope=openid&redirect_uri=http://test`
with `Authorization: Basic` for admin / admin. The proof is the product
`${a*b}` computes, in the error.

```sh
docker compose -f test/labs/spring-oauth/compose.yaml up -d --build
python3 test/labs/spring-oauth/validate.py
docker compose -f test/labs/spring-oauth/compose.yaml down
```
