# Langflow lab

Langflow for `apps.langflow` (CVE-2025-3248): `/api/v1/validate/code`,
without credentials, compiles the posted function definitions and runs
them, decorators included. Sign-in is required (auto login off) on 1.2.0
and 1.3.0. And CVE-2026-33017: the public flow build takes a posted flow
definition and runs its components' code.

| Port | Langflow | Expected |
|---|---|---|
| 9431 | 1.2.0 (vulhub's image) | `app.langflow.cve-2025-3248` |
| 9432 | 1.3.0 (the official image) | nothing: its version rules the probe out (and the endpoint wants an API key) |
| 10847 | 1.8.1 (official image, auto login on) | `app.langflow.cve-2026-33017` (at `--level intrusive`) |
| 10848 | 1.9.0 (official image, auto login on) | nothing |

```sh
docker compose -f test/labs/langflow/compose.yaml up -d
python3 test/labs/langflow/validate.py
docker compose -f test/labs/langflow/compose.yaml down
```

The check reads `/api/v1/version`, then posts a function whose decorator
is `exec("raise Exception('yawast<marker>-'+str(a*b))")`: the errors
returned hold the marker and the product. Nothing else runs.

**CVE-2026-33017.** At `--level intrusive`, where `/api/v1/auto_login`
hands out a token (as Langflow ships), the check creates a public flow
named `yawast-<random>`, posts
`/api/v1/build_public_tmp/<flow>/flow` without credentials, its `data` a
custom component whose module raises an exception holding a marker and a
product, reads the build's events (`/api/v1/build/<job>/events`, with the
token: the public events route answered 404 on 1.8.1), and deletes the
flow. 1.9.0 builds the stored, empty flow. With auto login off, a public
flow's ID would have to be known (a shared playground link), so the check
doesn't try.

**CVE-2026-0770.** With auto-login on (as Langflow ships), anyone
`/api/v1/auto_login` signs in has `/api/v1/validate/code` run their code.
The check posts the same decorator proof with auto_login's token: 1.8.1
and 1.9.0, auto-login on, run it; 1.2.0 and 1.3.0, auto-login off, hand
out no token. Sources put the fix after 1.7.3, but 1.9.0 still runs the
code for an auto-login user, so the check reports the exposure whatever
the release.
