# Unrestricted file upload

The same PHP upload handlers on three Apache PHP configurations, Express
with multer, and a JSP upload on Tomcat. Every handler keeps uploads in the
web root (`/uploads/`) and links to them.

| Handler | Checks |
|---|---|
| `open.php` | none |
| `typecheck.php` | the type the browser sent starts `image/` |
| `blocklist.php` | the last extension isn't `php` |
| `imagecheck.php` | the last extension is an image's, and `getimagesize()` reads it |
| `nophp.php` | no `.ph` anywhere in the name |
| `safe.php` | an image by its content and extension, stored under a name of its own |

| Server | Runs | Port |
|---|---|---|
| php-docker: the official `php:8.3-apache` | `\.php$` only | 8631 |
| php-debian: Debian's `libapache2-mod-php` | `.php`, `.phtml`, `.phar` | 8632 |
| php-legacy: `AddHandler application/x-httpd-php .php`, SSI for `.shtml` | `.php` anywhere in the name; `.shtml` | 8633 |
| node: Express, multer's diskStorage keeping the name, express.static | nothing | 8634 |
| tomcat: a JSP writing the upload into the web application | `.jsp` | 8635 |

    docker compose -f test/labs/upload/compose.yaml up -d --build --force-recreate
    python3 test/labs/upload/probe.py path/to/yawast

Recreate the containers between runs: the uploaded files stay.

What it showed:

- The comment-only proof works on the real servers: `GIF89a<?php /*a*/ ?>b`
  is served as `GIF89ab` where PHP runs it and unchanged where it doesn't,
  `<%-- a --%>b` as `b` from Tomcat, and `<!--#ywa -->b` as `[an error
  occurred while processing this directive]b` from Apache's SSI.
- The official image runs `.php` alone, so its blocklist and image check
  hold (`.phtml` and `a.php.gif` are stored and served as files). Debian's
  package runs `.phtml` past the blocklist. The legacy `AddHandler` runs
  `a.php.gif`, which also passes the image check: `GIF89a` is enough for
  `getimagesize()`. With every `.ph` refused, SSI's `.shtml` still runs
  there.
- Trusting the declared type lets `.php` through everywhere PHP runs, and
  an SVG (`image/svg+xml`) is served inline.
- multer keeps HTML, and express.static serves it as `text/html`.
- The safe handler is reported only as an anonymous upload: the site serves
  what anyone uploads, renamed.
