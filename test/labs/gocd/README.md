# GoCD lab

GoCD's server from the official images, for the generic
`inject.path-traversal` on CVE-2021-43287.

| Port | GoCD | Expected |
|---|---|---|
| 10792 | 21.2.0 | `inject.path-traversal` on `pluginName` (CVE-2021-43287) |
| 10793 | 21.3.0 | nothing |

```sh
docker compose -f test/labs/gocd/compose.yaml up -d   # emulated (amd64 only) on Apple silicon; a few minutes to start
python3 test/labs/gocd/validate.py
docker compose -f test/labs/gocd/compose.yaml down
```

The business continuity add-on serves
`/go/add-on/business-continuity/api/plugin?folderName=…&pluginName=…`
without authentication, and joins `pluginName` to the plugins directory
with `../` allowed: anyone reads the server's files (its configuration,
keys, the agents' tokens). Nothing links to it, so the product endpoints
catalog (`internal/endpoints/endpoints.yaml`) names it for GoCD (its
`/go/api/v1/health` answer), and `inject.path-traversal` finds
`/etc/passwd` through it. The validator waits for an answer below 500:
GoCD answers 503 while it starts.
