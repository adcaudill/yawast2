# GlassFish lab

vulhub's GlassFish images for `apps.glassfish-traversal`
(CVE-2017-1000028): the admin listener (HTTPS) decodes overlong UTF-8
`%c0%ae` as a dot, so `/theme/META-INF/` climbs to any file.

| Port | GlassFish | Expected |
|---|---|---|
| 9351 (admin), 9353 (applications), 4848 (admin) | 4.1 | `app.glassfish.cve-2017-1000028`, from 9351, and from 9353 through 4848 |
| 9352 (admin), 9354 (applications) | 5.1 | nothing (500) |

```sh
docker compose -f test/labs/glassfish/compose.yaml up -d
python3 test/labs/glassfish/validate.py
docker compose -f test/labs/glassfish/compose.yaml down
```

The admin console deploys on its first request (a 202 until then), which
takes a few minutes. The check requests
`/theme/META-INF/%c0%ae%c0%ae/…/etc/passwd` on the scanned origin and, if
that isn't port 4848, on `https://host:4848`; the 4.1 service maps its
admin listener to host port 4848 for that.
