# SmarterTools SmarterMail lab

SmarterMail build 9406 (Linux) from VulnCheck's image, for
`apps.smartermail`. No fixed build has an image.

| Port | SmarterMail | Expected |
|---|---|---|
| 10979 | build 9406 | `app.smartermail.cve-2025-52691`, `app.smartermail.cve-2026-23760`, `app.smartermail.cve-2026-24423` (firm) |

```sh
docker compose -f test/labs/smartermail/compose.yaml up -d
python3 test/labs/smartermail/validate.py
docker compose -f test/labs/smartermail/compose.yaml down
```

`/api/v1/licensing/about` answers without authentication, even before
setup: `{"version":"100.0.9406","edition":2,…}`. All three CVEs come
from that build, because each proof does harm:

| CVE | Fixed in build | The proof would |
|---|---|---|
| CVE-2025-52691 | 9413 | write a file to the server |
| CVE-2026-23760 | 9511 | change the system administrator's password |
| CVE-2026-24423 | 9511 | make the server run a hub's commands (ConnectToHub) |
