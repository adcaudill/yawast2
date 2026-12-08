---
layout: doc
title: "Web Cache Deception"
permalink: /rules/http.cache-deception/
section: reference
rule: http.cache-deception
description: "A cache in front of the site stores a visitor's own page under a URL that looks like a static file to the cache but that the application answers with the page: /account/x.css, /account;x.css, or a path the cache and the application resolve differently."
---
<!-- Generated from the rule catalog by scripts/update-site-data.sh; edit internal/rules/catalog instead. -->
{% raw %}
<p class="rule-meta"><code>http.cache-deception</code> <span class="badge sev-high">high</span> <a class="badge" href="https://cwe.mitre.org/data/definitions/524.html">CWE-524</a> <a class="badge" href="https://cwe.mitre.org/data/definitions/525.html">CWE-525</a></p>

## What it means

A cache in front of the site stores a visitor's own page under a URL that looks like a static file to the cache but that the application answers with the page: /account/x.css, /account;x.css, or a path the cache and the application resolve differently. An attacker sends a signed-in visitor a link to such a URL, then requests it and gets the visitor's page, with their personal data and any tokens in it, from the cache. yawast requested the URL with the visitor's cookies, then with none, and got the personal page both times. The URL held a random name, so the cache entry was the scan's own.

## Impact

An attacker who gets a signed-in user to open a link (in an email, a chat, an image on a forum) can then read that user's page from your cache: their personal details, orders, balances, and any API keys or CSRF tokens on it.

## How it works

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

## How yawast finds it

The [`http.cache-deception`](/checks/#http.cache-deception) check (Web cache deception): Requests the site's personal pages under URLs a cache takes for static files (/account/x.css, /account;x.css, /static/x/..%2f..%2faccount, and others, each with a random name), with the browser's cookies and then without, and reports personal pages a cache then serves to anyone. It runs at the safe level.

## References

- [PortSwigger - Web cache deception](https://portswigger.net/web-security/web-cache-deception)
- [PortSwigger Research - Gotta cache 'em all](https://portswigger.net/research/gotta-cache-em-all)
- [CWE-524](https://cwe.mitre.org/data/definitions/524.html)
- [CWE-525](https://cwe.mitre.org/data/definitions/525.html)

[All rules](/rules/) · [Suppressing a finding](/ci/#accepting-findings-ignore-rules)
{% endraw %}
