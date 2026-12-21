# Icinga Web 2 lab

Icinga Web 2 from the official images (not set up: the route needs no
sign-in), for `apps.icingaweb2` (CVE-2022-24716).

| Port | Icinga Web 2 | Expected |
|---|---|---|
| 10774 | 2.9.5 | `app.icingaweb2.cve-2022-24716` (certain) |
| 10775 | 2.9.6 | nothing (404) |

```sh
docker compose -f test/labs/icingaweb2/compose.yaml up -d
python3 test/labs/icingaweb2/validate.py
docker compose -f test/labs/icingaweb2/compose.yaml down
```

The route for libraries' static files (`/lib/<library>/<path>`) looked
the `icinga-php-thirdparty` library's files up from the filesystem's
root: `/lib/icinga/icinga-php-thirdparty/etc/passwd` is `/etc/passwd`. It
isn't a `../` climb (Apache normalizes those before PHP sees them), so the
generic traversal checks can't reach it; the check recognizes Icinga Web
2's sign-in page and asks for that path below its base.
