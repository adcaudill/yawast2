# WordPress Kubio lab

WordPress with the Kubio AI Page Builder plugin, for
`apps.wordpress-kubio` (CVE-2025-2294): with
`__kubio-site-edit-iframe-preview` set, a page includes the PHP file named
in `__kubio-site-edit-iframe-classic-template`, for anyone.

| Port | Kubio | Expected |
|---|---|---|
| 10201 | 2.5.1 | `app.wordpress.cve-2025-2294` |
| 10202 | 2.5.2 (fixed) | nothing: its readme's stable tag rules the probe out (and it includes nothing) |

Each site is WordPress 6.8, installed with Kubio by a one-off `wp-cli`
container (`setup.sh`). Kubio is closed on wordpress.org; its release
zips are still served, and the setup installs them by URL.

```sh
docker compose -f test/labs/wordpress-kubio/compose.yaml up -d
python3 test/labs/wordpress-kubio/validate.py
docker compose -f test/labs/wordpress-kubio/compose.yaml down -v
```

The probe includes `/etc/passwd`, which holds no PHP: nothing runs.
