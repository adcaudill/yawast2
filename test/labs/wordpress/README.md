# WordPress lab

Three real WordPress sites, for validating yawast's WordPress checks
(`apps.wordpress`, WordPress version detection in `software.versions`,
`discovery.files`, `auth.user-enum`) and for catching generic checks'
false positives on WordPress.

| Site | URL | What it is |
|---|---|---|
| current | http://127.0.0.1:8971/ | WordPress 7.1.5 (the `wordpress:php8.3-apache` image), as commonly deployed: pretty permalinks, PHP's errors shown as text (the image's `html_errors = Off`), the plugins `apps.wordpress` requests files of installed |
| old | http://127.0.0.1:8972/blog/ | WordPress 6.2 (`wordpress:6.2-php8.1-apache`) in a subdirectory, plain permalinks (the REST API only at `?rest_route=`), PHP's errors shown as HTML, the same plugins (the releases that install on 6.2) |
| hardened | http://127.0.0.1:8973/ | WordPress 7.1.5 hardened by a must-use plugin ([mu-plugins/lab-hardening.php](mu-plugins/lab-hardening.php)): errors hidden, no generator tag, `readme.html` and `license.txt` removed, the users endpoint and author archives closed to visitors, one sign-in error for every failure, no X-Pingback |

Each site has two accounts: `labadmin` (an administrator, with a random
password nobody knows) and `jdoe` (an author), each with a published post.
MariaDB 11.4 holds the three databases.

## Running it

```sh
docker compose -f test/labs/wordpress/compose.yaml up -d
docker compose -f test/labs/wordpress/compose.yaml wait setup   # installs the sites, once
python3 test/labs/wordpress/probe.py "$(which yawast)"
docker compose -f test/labs/wordpress/compose.yaml down -v      # -v: start fresh next time
```

The `setup` service installs each site with wp-cli and downloads the plugins
from wordpress.org (the first start takes a few minutes); an installed site
is left as it is. Two plugins on `apps.wordpress`'s list, `related-posts`
and `wpcontentguard`, are no longer on wordpress.org.

`probe.py` runs a full scan of each site (`--level intrusive`) and prints
what yawast found about it: WordPress's version and whether it's outdated,
the users listed each way, plugin path disclosures, X-Pingback, version
files, and every rule reported, so a false positive on WordPress shows as a
difference from `expected.json` (it exits non-zero on any).

## Results

As of yawast 0.16.0 in development:

| | current | old | hardened |
|---|---|---|---|
| Version | 7.1.5, current (generator tag) | 6.2.2, outdated (generator tag) | 7.1.5, current (wp-login.php's styles) |
| Users: REST API | labadmin, jdoe (`/wp-json/wp/v2/users`) | labadmin, jdoe (`?rest_route=`) | - |
| Users: author archives | labadmin, jdoe (`?author=1` redirects to `/author/labadmin/`) | labadmin, jdoe (the archive's body class) | - |
| Users: sign-in form | labadmin (response) | labadmin (response) | - |
| Plugin path disclosure | 16 files | 10 files | - |
| X-Pingback, readme.html, license.txt | reported | reported | - |

What the lab found and fixed:

- **Plugin path disclosure** matched only PHP's HTML errors. The official
  Docker image shows them as text (`html_errors = Off`), and warnings name
  the path as well as fatal errors: nothing was found on the current site.
  It matches both now. Of yawast-ng's 25 plugin files, 9 still disclose the
  path on current plugin releases; 7 files of the same plugins that do were
  added. Every plugin installed from the list still has files that disclose
  it, except Jetpack, whose only ones are build output.
- **Users** were listed only through the REST API. Author archives
  (`?author=N`) are tried too, and reported separately: closing one leaves
  the other open.
- **User enumeration on the sign-in form** found nothing: the username
  field is named `log`, the form needs the test cookie its page sets (or
  every attempt gets "cookies are blocked"), and the account names aren't
  common ones. The form's page is loaded first now, as a browser does,
  `log` is recognized, and usernames the site disclosed are tried (up to
  five, within the per-account attempt limit).
- **`readme.html`** hasn't named the version since WordPress 3.x, so it
  wasn't reported; it is now, for naming WordPress.
- **False positives** on every WordPress site, now gone:
  - CORS: the REST API reflects every origin with credentials, but
    WordPress treats a request without its `X-WP-Nonce`, which another
    origin can't read, as signed out. Responses whose
    `Access-Control-Allow-Headers` name `X-WP-Nonce` aren't reported.
  - Cookies: `wp-login.php` deletes its authentication cookies (expired,
    twice each), which were reported as missing HttpOnly and SameSite and
    as duplicates. Cookies being deleted aren't judged now.

Findings on WordPress that are real: `http.host-header.reflected`
(WordPress's canonical redirect keeps the request's Host when only the port
differs), the test cookie without SameSite (and, on 6.2, HttpOnly), and on
the old site Apache's own 404 page and internal address at `/`.

## Lab notes

- WordPress's REST API lists only users with published posts, so each
  account has one.
- The hardened site's `?author=` redirect runs at `template_redirect`
  priority 1: at the default, WordPress's canonical redirect sends visitors
  to the author archive first.
