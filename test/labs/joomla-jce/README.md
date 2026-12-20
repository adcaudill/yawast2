# Joomla JCE lab

Joomla 5 from the official image (it installs itself on first start, from
the compose file's settings), each site with its own MySQL database, and
the JCE editor installed by `setup.sh` from JCE's GitHub releases with
Joomla's CLI, for `apps.joomla-jce` (CVE-2026-48907).

| Port | JCE | Expected |
|---|---|---|
| 10947 | 2.9.99.4 | `app.joomla.cve-2026-48907` |
| 10948 | 2.9.99.5 | nothing |

```sh
docker compose -f test/labs/joomla-jce/compose.yaml up -d
sh test/labs/joomla-jce/setup.sh
python3 test/labs/joomla-jce/validate.py
docker compose -f test/labs/joomla-jce/compose.yaml down -v
```

Before 2.9.99.5, JCE's administration controllers answer tasks routed
through the site's own `index.php` without checking who asks: profiles
are created and imported (a form token any page gives is all they
check), and a profile allowing PHP uploads runs code. The fix adds
`core.manage` and token checks to each task. The check asks for the
control panel's feed task (`index.php?option=com_jce&task=cpanel.feed`)
without credentials or a token: 2.9.99.4 answers with the feed as JSON
(the server fetches JCE's news feed), 2.9.99.5 redirects (invalid token).
Nothing is created.
