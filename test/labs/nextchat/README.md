# NextChat lab

NextChat (ChatGPT-Next-Web) from the official images, for
`apps.nextchat`. No API key is needed for the probe.

| Port | NextChat | Expected |
|---|---|---|
| 10804 | 2.11.2 | `app.nextchat.cve-2023-49785` |
| 10805 | 2.12.3 | nothing |

```sh
docker compose -f test/labs/nextchat/compose.yaml up -d
python3 test/labs/nextchat/validate.py
docker compose -f test/labs/nextchat/compose.yaml down
```

`/api/cors/<scheme>/<host>/<path>` fetches the URL it names, for anyone,
and answers with it (CVE-2023-49785: server-side request forgery, and
pages served on NextChat's origin). The check asks it for NextChat's own
`/api/config`, at the target's address and at `localhost:3000` (the
container's port, which is what answered here): the configuration's JSON
through the route is the finding. 2.12.3 answers the application's page.
Next.js redirects a trailing slash away, so the probe has none.
