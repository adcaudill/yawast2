# ntopng lab

ntopng, each with its own Redis, for `apps.ntopng`.

| Port | ntopng | Expected |
|---|---|---|
| 10825 | 4.2 (vulhub's image) | `app.ntopng.cve-2021-28073` |
| 10826 | current (ntop's `latest`, the only tag it publishes) | nothing |

```sh
docker compose -f test/labs/ntopng/compose.yaml up -d   # the current release takes a minute (503 until then)
python3 test/labs/ntopng/validate.py
docker compose -f test/labs/ntopng/compose.yaml down
```

ntopng lets requests for static files (`.css`) past its login, but cuts
the path it opens at 255 bytes. The check asks `/lua/as_stats.lua` (the
control: a redirect to the login), then
`/lua/<%2e%2f n times>as_stats.lua.css` for n from 90 to 120 (vulhub's
PoC's range; the padding depends on where ntopng is installed). The
Autonomous Systems page answered is the finding: at 103 in vulhub's
image.
