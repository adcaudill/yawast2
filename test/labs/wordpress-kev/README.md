# WordPress KEV plugins lab

WordPress 5.9 on PHP 7.4, with two plugins CISA lists as exploited, each
site installed by a one-off `wp-cli` container (`setup.sh`), and a
self-hosted interactsh-server answering the lab's DNS
(`*.oast.example.com`) for `--oob`.

| Port | Plugins | Expected |
|---|---|---|
| 10910 | interactsh-server (token `lab-only-oob-token`) | |
| 10911 | File Manager 6.0, Social Warfare 3.5.2 | `app.wordpress.cve-2020-25213`; `app.wordpress.cve-2019-9978` (firm; certain with `--oob`) |
| 10912 | File Manager (current), Social Warfare 3.5.3 | nothing |

```sh
docker compose -f test/labs/wordpress-kev/compose.yaml up -d
python3 test/labs/wordpress-kev/validate.py
docker compose -f test/labs/wordpress-kev/compose.yaml down -v
```

- **File Manager** (`apps.wordpress-file-manager`, CVE-2020-25213): 6.0
  to 6.8 ship elFinder's `connector.minimal.php`, which answers anyone;
  the exploit uploads PHP through it. The check asks it to open its root
  (`cmd=open`) and reports the listing, and whether it says it's
  writable; nothing is uploaded. wordpress.org serves only 6.0 (as
  published: the plugin's own zip inside another, which `setup.sh`
  unwraps) and the current release, which stands for the fixed one.
- **Social Warfare** (`apps.wordpress-social-warfare`, CVE-2019-9978):
  before 3.5.3, `?swp_debug=load_options&swp_url=URL` on
  `admin-post.php` fetches the URL for anyone and evaluates what it finds
  between `<pre>` tags. The check reads the release from the readme
  (firm) and, with `--oob`, has the site fetch the out-of-band host
  (certain). The host's answer has no `<pre>`, so the plugin evaluates
  `return ;`, gets no array, and answers "No changes made" (a 500): nothing
  runs or changes.
