# LiteLLM lab

LiteLLM's proxy from its official images, with a Postgres database (the
proxy needs one to store keys) and a master key, for `apps.litellm`
(CVE-2026-42208).

| Port | LiteLLM | Expected |
|---|---|---|
| 10906 | 1.83.6 | `app.litellm.cve-2026-42208` |
| 10907 | 1.83.7 | nothing |

```sh
docker compose -f test/labs/litellm/compose.yaml up -d
python3 test/labs/litellm/validate.py
docker compose -f test/labs/litellm/compose.yaml down
```

From 1.81.16 up to 1.83.7, the proxy's key lookup
(`PrismaClient.get_data`, the `combined_view` query) builds its SQL with
`WHERE v.token = '{token}'`. Keys starting with `sk-` are hashed first;
any other goes in as written. The check posts `/chat/completions` with
`Authorization: Bearer yawast' || (SELECT pg_sleep(n)) || '` and times
the 401 (a 0 control, the delay doubled); nothing is read or written.
1.83.7 passes the key as a parameter.

The generic SQL injection checks don't test the Authorization header
here: they test headers whose value changes the page, and a proxy answers
401 to every key it doesn't know.
