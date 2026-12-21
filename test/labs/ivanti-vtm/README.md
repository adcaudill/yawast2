# Ivanti Virtual Traffic Manager lab

vTM 22.7R1 from VulnCheck's image (the EULA accepted for the lab), for
`apps.ivanti-vtm`. No fixed release (22.7R2 or later) has an image.

| Port | vTM | Expected |
|---|---|---|
| 10975 (https) | 22.7R1 | `app.ivanti-vtm.cve-2024-7593` (firm) |

```sh
docker compose -f test/labs/ivanti-vtm/compose.yaml up -d
python3 test/labs/ivanti-vtm/validate.py
docker compose -f test/labs/ivanti-vtm/compose.yaml down
```

Without `ZEUS_EULA=accept` the container exits at once.

`/apps/zxtm/wizard.fcgi?section=Access+Management%3ALocalUsers` sends
the request to sign in. With `error=1` first, 22.7R1 serves the local
users page without a session, including its create-user form
(`form_newusername`, `form_password1`, `form_create_user`). The exploit
POSTs that form with `group=admin`; the check only GETs the page.

The `Main Login` section that some write-ups name answers 404 with
`error=1` here.

The finding is firm, not certain, because there's no fixed build to show
that the fix refuses the page.
