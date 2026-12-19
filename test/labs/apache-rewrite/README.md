# Apache httpd mod_rewrite lab

The official httpd images with pages served from `.html` files by a rewrite
(`rewrite.conf`: `RewriteRule "^/html/(.*)$" "/$1.html"`, the shape Orange
Tsai's Confusion Attacks write-up shows) and `/usr/share` granted, as
Debian's and Ubuntu's `apache2.conf` grant it, for the generic
`http.static-traversal`.

| Port | httpd | Expected |
|---|---|---|
| 10611 | 2.4.59 (CVE-2024-38475) | `http.static-traversal` (certain), `rewrite-truncation`: `/html/usr/share/common-licenses/GPL-3%3F` |
| 10612 | 2.4.60 | nothing (403) |

```sh
docker compose -f test/labs/apache-rewrite/compose.yaml up -d
python3 test/labs/apache-rewrite/validate.py
docker compose -f test/labs/apache-rewrite/compose.yaml down
```

Before 2.4.60, mod_rewrite put a back-reference's `%3F` in the
substitution as `?`, which cut off what the rule appends (`.html`), and
a substitution starting with the back-reference is tried as a filesystem
path first: `/html/usr/share/common-licenses/GPL-3%3F` is the file
`/usr/share/common-licenses/GPL-3`. `/etc/passwd` isn't served either
way (the stock `<Directory />` denies it), so the check asks for a file
under `/usr/share` too, and requires the same path without `%3F` not to
serve it.

CVE-2024-38474 (the same truncation, running scripts from directories
not meant to run them) needs a script handler set up for it, and isn't
here.
