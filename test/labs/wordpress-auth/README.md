# WordPress lab: an authenticated scan of an old site

WordPress 5.4.2 (June 2020) with plugins at releases that have known
vulnerabilities, for an authenticated scan as the site's administrator:
that the scan signs in, keeps its session, crawls wp-admin, finds what's
there to find, and leaves the site as it found it.

```sh
docker compose -f test/labs/wordpress-auth/compose.yaml up -d
docker compose -f test/labs/wordpress-auth/compose.yaml wait setup   # installs the site, once
test/labs/wordpress-auth/snapshot.sh > before.txt
YAWAST_LOGIN_PASSWORD=Lab-admin-pass-1 yawast scan http://127.0.0.1:8981/ --level intrusive \
  --enable inject.dom.browser --login-user labadmin --login-url http://127.0.0.1:8981/wp-login.php
test/labs/wordpress-auth/snapshot.sh > after.txt && diff before.txt after.txt
docker compose -f test/labs/wordpress-auth/compose.yaml down -v      # -v: start fresh next time
```

The site is at http://127.0.0.1:8981/. Accounts: `labadmin` /
`Lab-admin-pass-1` (administrator) and `jdoe` / `Lab-author-pass-1`
(author). Nothing updates itself (`AUTOMATIC_UPDATER_DISABLED`).
`snapshot.sh` prints the site's state (core version, plugins, users,
posts, comments, settings, uploads): the scan may add comments, drafts, and
its marker uploads, and nothing else may change.

## The plugins and their vulnerabilities

Each confirmed by hand on the lab (harmless reads and sleeps):

| Plugin | Release | Vulnerability | Where |
|---|---|---|---|
| WP Statistics | 13.0.7 | SQL injection (CVE-2021-24340), time-based | `wp-admin/admin.php?page=wps_pages_page&ID=` (signed in) |
| WP Google Maps | 7.11.17 | SQL injection (CVE-2019-10692): `fields` is put in the SELECT | `wp-json/wpgmza/v1/markers/?filter={}&fields=` (anyone) |
| Duplicator | 1.3.26 | Path traversal file download (CVE-2020-11738): reads wp-config.php | `wp-admin/admin-ajax.php?action=duplicator_download&file=` (anyone) |
| Loginizer | 1.6.3 | SQL injection (CVE-2020-27615) in the failed sign-in's username, time-based | `wp-login.php` `log` (anyone) |
| Photo Gallery | 1.5.68 | SQL injection and XSS in its AJAX (CVE-2021-24139 and others) | `admin-ajax.php?action=bwg_frontend_data` (needs a gallery; none is set up) |
| Contact Form 7 | 5.3.1 | Unrestricted upload by file name (CVE-2020-35489) | the Contact page's form (no file field by default) |
| wpDiscuz | 7.0.4 | Unauthenticated file upload (CVE-2020-24186) | the comment form's image upload (`admin-ajax.php?action=wmuUploadFiles`) |

Loginizer also locks out an address after three failed sign-ins (15
minutes), as many sites do: a scan that signs in after failures must cope.

WP File Manager 6.0 (CVE-2020-25213) was planned; wp-cli won't install it
(it was closed on wordpress.org), and showing it needs a file written.

## Results

As of yawast 0.16.0 in development (about 110 minutes, 250,000 requests,
`held_requests` about 1,000):

| Plugin / area | Found |
|---|---|
| WP Statistics SQL injection | `inject.sqli` at `admin.php?page=wps_pages_page` `ID` (time-based, MySQL) |
| WP Google Maps SQL injection | not found in that scan (the route without `filter={}` and a column name); since then `discovery.product-endpoints` recognizes the plugin by its readme and gives `inject.sqli` the route with both, which finds it time-based (`fields`) |
| Duplicator path traversal | not found in that scan (the action is linked from nowhere); since then `discovery.product-endpoints` recognizes the plugin by its readme and gives `inject.path-traversal` the action, which reads a file outside the plugin's directory (certain, without signing in) |
| Loginizer SQL injection | not found by `inject.sqli`: the sign-in form isn't injected into, as a failed sign-in counts toward a lockout (Loginizer's own, here); since then `apps.wordpress-loginizer` reports 1.6.3 from its readme (tentative, version only) |
| Photo Gallery, Contact Form 7, wpDiscuz | not found: no gallery is set up; the form has no file field; wpDiscuz's upload is an AJAX action no page names |
| WordPress | outdated and unsupported (5.4.2), users listed (REST API and archives), `readme.html` and `license.txt`, a password change without the current password (WordPress's design), comments' HTML stored for administrators (`unfiltered_html`, by design) |
| Plugins' scripts | vulnerable libraries (handlebars, jQuery Mobile, DataTables, ...), DOM flows in Photo Gallery's and WP Statistics' scripts, a source map |
| Duplicator's diagnostics | phpinfo and the server's internal IP, on its tools page |

The site was left as it was found: the scan added comments (the comment
forms injected into and seeded with stored-XSS markers) and its marker
uploads, and changed nothing else.

What the lab found and fixed (see the changelog):

- **Safety.** The first scan, as the administrator, installed seven plugins,
  activated three, deleted one, updated another, and saved the General
  Settings form with a probe in the site's address, breaking the site
  (every request redirected to `http://127.0.0.1:8981yw...`). The safety
  filter now holds action links and forms that install, activate, update,
  import, or save; links carrying a CSRF token and an action; and forms
  that set the site's address or settings (`option_page`, `siteurl`). The
  second scan deactivated a plugin: stored XSS fetched the Deactivate links
  on the page a form there led to without asking the filter. It asks now,
  and the HTTP client refuses a GET whose URL looks destructive whichever
  check sends it (`held_requests` in the report). xenon's site
  administration area (`/members/site-admin/`) records any such action, and
  the authenticated integration test fails on one.
- **Uploads.** Injection requests into the media uploader's form stored a
  `test.txt` each (387 files): file inputs are sent empty now, as a
  browser sends one with no file chosen.
- **Time-based false positive.** `update-core.php?force-check` is slow at
  random (it waits on wordpress.org) and matched the four timings of a
  3-second command injection by chance; confirmation repeats a delay and a
  control now.
- **CL.TE smuggling false positive** on Apache alone, which was slow to
  answer the request after a probe that waited.
- **Requests.** SQL Server's, Oracle's, and PostgreSQL's time-based payloads
  aren't sent to WordPress (MySQL or SQLite only); the menu editor's
  hundreds of indexed fields (`menu-item-title[12]`, ...) are one point
  each, not one per menu item.
- **WordPress REST routes**: `discovery.wp-rest` (new).
