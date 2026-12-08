---
impact: >-
  An attacker who gets a signed-in user to open a link (in an email, a chat,
  an image on a forum) can then read that user's page from your cache: their
  personal details, orders, balances, and any API keys or CSRF tokens on it.
---
A cache decides what to store from the URL: `/account;x.css` ends in
`.css`, so it looks like a stylesheet anyone may share. The application
reads the same URL differently, and answers it with the visitor's account
page. Whoever requests the URL next gets the stored copy.

yawast starts from the site's personal pages: those whose answer with the
browser's cookies (the scan's session, or the cookies the site's own pages
set) says something, the same each time, that the answer without them
doesn't. It requests each URL below with the cookies, and needs the
personal page, then with no credentials at all: the personal page again
means the cache stored it. Every URL holds a random name, so the cache
entry is the scan's own, and no visitor's page is replaced:

- **Path mapping**: `/account/<random>.css`, for applications that answer
  anything below a page's path (PHP's `PATH_INFO`, REST-style routes).
- **Delimiters**: `/account;<random>.css`, and `%00`, `%0a`, `%23`, `%3f`
  and others, where the application stops reading the path (Spring's
  matrix variables, OpenLiteSpeed's `%00`).
- **Normalization by the application**: `/static/<random>/..%2f..%2faccount`,
  which a cache rule for `/static/` stores and a web server that decodes
  and resolves paths (nginx, IIS) answers with `/account`.
- **Normalization by the cache**: `/account;%2f%2e%2e%2fstatic/<random>`,
  which a cache resolves to `/static/<random>` while the application stops
  at the delimiter.
- **Fixed names**: `robots.txt`, `favicon.ico`, and formats an application
  serves its pages in (a Rails action without `respond_to` answers
  `/account.css`). These have no room for a random name in the path, so
  they're tried only when the cache is shown to key on the query string,
  and with a random query.

The `technique` field of the evidence says which one worked.

## How to fix it

Mark personal responses as not storable, and make the cache honor that for
every URL, static-looking or not:

```http
Cache-Control: no-store
```

```nginx
# nginx: don't override the application's headers for assets
location ~* \.(css|js|png)$ {
    proxy_cache assets;
    # no proxy_ignore_headers Cache-Control Set-Cookie;
}
```

Then close the discrepancy where it starts:

- Answer only the paths the application serves: 404 for `/account/x.css`
  (turn off `PATH_INFO` with `AcceptPathInfo Off`, or `cgi.fix_pathinfo=0`
  behind nginx), and formats it doesn't render (`respond_to` in Rails).
- Store a static-looking URL only when the response's `Content-Type` is
  what the extension says (Cloudflare's Cache Deception Armor), or only
  from the directories that hold static files, matched on the path the
  application will see.
- Key the cache on the session (`Vary: Cookie`) for responses that use it,
  as Flask does.
