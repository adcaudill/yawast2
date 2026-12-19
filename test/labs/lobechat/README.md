# LobeChat lab

LobeChat from the official images, for `apps.lobechat`.

| Port | LobeChat | Expected |
|---|---|---|
| 10807 | 0.150.5 | `app.lobechat.cve-2024-32964` |
| 10808 | 0.150.6 | `app.lobechat.cve-2024-47066` |
| 10809 | 1.19.12 | `app.lobechat.cve-2024-47066` |
| 10810 | 1.19.13 | nothing |

```sh
docker compose -f test/labs/lobechat/compose.yaml up -d
python3 test/labs/lobechat/validate.py
docker compose -f test/labs/lobechat/compose.yaml down
```

`/api/proxy` fetches the URL posted to it, for anyone. The check posts
the site's own robots.txt at `localhost:3210` (the container's port) and
at the target's address: robots.txt answered is CVE-2024-32964. 0.150.6
refuses internal host names ("Not support internal host proxy"), but not
`0.0.0.0`: that answered is CVE-2024-47066. 1.19.13 answers the
application's page. robots.txt changed between releases, so the check
compares with the target's own.
