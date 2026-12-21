# LiteLLM lab

LiteLLM's proxy from its official images, with a Postgres database (the
proxy needs one to store keys) and a master key, for `apps.litellm`.

| Port | LiteLLM | Expected |
|---|---|---|
| 10906 | 1.83.3 | `app.litellm.cve-2026-42208`, `app.litellm.cve-2026-42271`, `app.litellm.cve-2026-59822` |
| 10907 | 1.83.7 | `app.litellm.cve-2026-59822` |
| 10915 | 1.84.0 | nothing |

```sh
docker compose -f test/labs/litellm/compose.yaml up -d
python3 test/labs/litellm/validate.py
docker compose -f test/labs/litellm/compose.yaml down
```

- **CVE-2026-42208** (1.81.16 up to 1.83.7): the key lookup
  (`PrismaClient.get_data`, the `combined_view` query) builds its SQL with
  `WHERE v.token = '{token}'`. Keys starting with `sk-` are hashed first;
  any other goes in as written. The check posts `/chat/completions` with
  `Authorization: Bearer yawast' || (SELECT pg_sleep(n)) || '` and times
  the 401 (a 0 control, the delay doubled); nothing is read or written.
  The generic SQL injection checks don't test the Authorization header
  here: they test headers whose value changes the page, and the proxy
  answers 401 to every key it doesn't know.
- **CVE-2026-59822** (before 1.84.0): the MCP endpoint, `/mcp/`, replaces
  a key that fails to validate with an empty identity. The check sends an
  MCP `initialize` with a random `sk-` key: 1.83.x answers it, 1.84.0
  fails.
- **CVE-2026-42271** (1.74.2 up to 1.83.7): `/mcp-rest/test/connection`
  spawns the command of a stdio configuration, for any key. Starlette's
  BadHost (CVE-2026-48710) takes the key away: with
  `Host: <host>/?yw=`, `request.url`'s path is `/`, and LiteLLM's route
  check, which strips the base URL's path (built from the same header),
  sees a public route. The check posts a configuration whose command is
  `sleep n` that way and times it. The 1.83.6 nightly already asks for an
  admin there, so the lab runs 1.83.3; 1.83.7's answer to the same
  request is a 403 for want of the role.

The BadHost header alone, on any LiteLLM before Starlette 1.0.1, turns a
401 into a 403 about the empty key's role: past authentication, short of
anything. `http.forbidden-bypass` (see `test/labs/starlette-badhost`)
reports the bypass where it reaches a page.
