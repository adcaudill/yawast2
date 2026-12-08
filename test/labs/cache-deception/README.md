# Web cache deception lab

Caches in front of applications, configured the usual ways, for
validating `http.cache-deception`. Each application's home page starts a
session (the framework's own: `JSESSIONID`, `PHPSESSID`, Rails' encrypted
cookie, Flask's signed cookie) and links to an account page that names the
visitor; the scan uses those cookies, as a visitor's browser has them.

| Service | Port | Cache | Application |
|---|---|---|---|
| nginx-spring | 8541 | nginx: static extensions, ignoring the origin's `Cache-Control`, `Expires`, and `Set-Cookie` | Spring Boot (Tomcat) |
| nginx-spring-static | 8542 | nginx: everything under `/static/`, the same way | Spring Boot (Tomcat) |
| nginx-php | 8543 | nginx: static extensions, ignoring the origin's headers | PHP 8.3 on Apache (`/account.php`) |
| nginx-rails | 8544 | nginx: static extensions, ignoring the origin's headers | Rails 8 |
| varnish-flask | 8545 | Varnish: everything under `/static/`, cookies or not | nginx (resolving the path) → Flask |
| nginx-spring-safe | 8546 | nginx: static extensions, honoring `Cache-Control` | Spring Boot, the account page `no-store` |
| varnish-php | 8547 | Varnish's built-in rules | PHP 8.3 on Apache |
| varnish-php-static | 8548 | Varnish: everything under `/static/`, cookies or not | nginx (resolving the path) → PHP |

## Running it

```sh
docker compose -f test/labs/cache-deception/compose.yaml up -d --build
python3 test/labs/cache-deception/probe.py "$(which yawast)"
docker compose -f test/labs/cache-deception/compose.yaml down
```

`probe.py` scans each cache (`recon.root`, `discovery.crawl`,
`http.cache-deception`) and compares each finding's page, technique, and
URL (the random name as `*`) with [expected.json](expected.json).

## What it showed

| Service | Found |
|---|---|
| nginx-spring | `/account;*.css`: Spring reads `;` as the start of matrix variables |
| nginx-php | `/account.php/*.css`: PHP answers `/account.php/anything` (PATH_INFO) |
| nginx-rails | `/account.css?ywcb=*`: an action that renders without `respond_to` answers `/account.css`, `.js`, and `.ico` with the page |
| varnish-php-static | `/static/*/..%2f..%2faccount.php`: Varnish matches `/static/` on the URL as it came, nginx decodes and resolves it to `/account.php` |
| nginx-spring-static, varnish-flask, nginx-spring-safe, varnish-php | - |

- Each finding is the account page, with the visitor's name, served to a
  request with no cookies at all. Every URL holds a random name (`*`), so
  the cache entry is the scan's own.
- Rails' formats leave no room for a random name in the path. yawast
  tries them only after showing that the cache keys on the query string
  (one of the site's own stylesheets, requested twice with a random query,
  is a hit the second time and a miss with another), and adds a random
  query, so `/account.css` itself is never stored.
- nginx-spring-static: the cache resolves `/account;%2f%2e%2e%2fstatic/x`
  to `/static/x` (nginx matches locations on the decoded, resolved path),
  but Tomcat doesn't answer it with `/account`: it strips `;` parameters
  only up to the next `/`, and an encoded one isn't. This discrepancy
  needs an application that stops at the delimiter whatever follows it;
  yawast still tries it.
- varnish-flask: Flask sends `Vary: Cookie` with every response that uses
  the session, and Varnish keys on it, so a request without the cookie
  never gets the visitor's copy. The same cache rule in front of PHP
  (varnish-php-static), which sends no `Vary`, stores the visitor's page.
- nginx-spring-safe and varnish-php: honoring `Cache-Control: no-store`, or
  not storing requests with cookies (Varnish's built-in rules), is enough.
- Path mapping isn't tried on Spring or Rails pages: they answer
  `/account/x` with 404, which yawast checks first.
