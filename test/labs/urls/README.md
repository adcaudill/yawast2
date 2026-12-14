# CORS and secrets-in-URLs lab

Real CORS middleware and real session handling, for validating `http.cors`
(which origins are allowed with credentials) and `http.urls` (passwords,
session IDs, and tokens in URLs). Each piece is set up the usual ways, right
and wrong, so a check is measured against what the software actually does
with an origin or a session, not against a description of it.

Scan it as `localhost`, not 127.0.0.1: the CORS allow-lists stand in for
`example.com` with `localhost`, so subdomain origins (`https://x.localhost`)
exist.

| Service | Port | What |
|---|---|---|
| express | 8401 (HTTP), 8402 (HTTPS, through nginx) | the `cors` package 2.8.5 with credentials: `origin: true` (`/reflect`), a list with `"null"` (`/null`), `/localhost(:\d+)?$/` (`/suffix`), a `startsWith` function (`/prefix`), the name not followed by a dot or word character (`/boundary`), or not by a dot (`/not-a-dot`), anchored subdomains (`/subdomains`), `^https?://` (`/any-scheme`), an exact list (`/exact`); and `/no-credentials` |
| flask | 8403 (HTTP), 8404 (HTTPS, through nginx) | Flask-CORS 5.0.1 with `supports_credentials`: `origins="*"` (`/reflect`), `https://.*\.localhost(:\d+)?` (`/subdomains`), `https?://localhost(:\d+)?` (`/any-scheme`), an exact list (`/exact`) |
| nginx | 8405 (HTTP), 8406 (HTTPS) | `add_header` with `$http_origin` (`/reflect`), a `map` matching `localhost` anywhere (`/unanchored`), anchored subdomains (`/subdomains`), an optional scheme (`/any-scheme`), an exact `map` (`/exact`) |
| php | 8407 | PHP 8.4 (production settings): `/trans-sid/` with `session.use_trans_sid` on (PHP adds `PHPSESSID` to links), `/cookies-only/` (defaults); sign-in forms with `method="get"`, no method, and `method="post"`, and one that redirects to `welcome.php?user=...&password=...`, for the account `alice` / `Lab-Password-1`; links with an email address, an API key, and a password-reset token |
| tomcat | 8408 | Tomcat 11: `/rewrite/` (the default session tracking: links through `encodeURL` get `;jsessionid=`), `/cookies/` (the same pages, `tracking-mode` COOKIE) |

The HTTPS services use a self-signed certificate for `localhost`.

## Running it

```sh
docker compose -f test/labs/urls/compose.yaml up -d --build
python3 test/labs/urls/probe.py "$(which yawast)"
docker compose -f test/labs/urls/compose.yaml down
```

`probe.py` scans each CORS service over HTTP and HTTPS (`recon.root`,
`discovery.crawl`, `http.cors`) and prints, per endpoint, what was allowed:

| | |
|---|---|
| A | any origin (`http.cors.origin-reflected`) |
| N | `null` |
| P | the site's name followed by another domain (a prefix match) |
| S | another domain ending in the site's (a suffix match) |
| U | a subdomain's name followed by another domain (a subdomain pattern not anchored at the end) |
| C | the site's name followed by a character browsers accept in host names, and another domain |
| X | the site's name with a letter for the dot before its domain (dots unescaped) |
| D | any subdomain (`http.cors.subdomain-trusted`) |
| H | the site over `http://`, on HTTPS (`http.cors.http-origin-trusted`) |
| - | nothing |

Then it scans PHP and both Tomcat contexts signed out, and PHP signed in
through the GET form and through the redirecting sign-in (`auth.login`, in a
browser), listing the `http.urls` findings. It exits non-zero when anything
differs from [expected.json](expected.json); `--write-expected` records a new
baseline.

## What it showed

| endpoint | express http | express https | flask http | flask https | nginx http | nginx https |
|---|---|---|---|---|---|---|
| /reflect | A | A | A | A | A | A |
| /null | N | N | - | - | - | - |
| /suffix | S | S | - | - | - | - |
| /prefix | P | P | - | - | - | - |
| /unanchored | - | - | - | - | P | P |
| /boundary | C | CH | - | - | - | - |
| /not-a-dot | C | CH | - | - | - | - |
| /subdomains | D | D | U | U | D | D |
| /any-scheme | - | H | P | P | - | H |
| /exact | - | - | - | - | - | - |
| /no-credentials | - | - | - | - | - | - |

- **Flask-CORS anchors its patterns only at the start.** It matches them
  with `re.match` (`flask_cors.core.try_match`), so `https://.*\.localhost`
  also allows `https://x.localhost.attacker.example.net`, and
  `https?://localhost` allows `https://localhost.attacker.example.net`:
  domains anyone can register. Both are reported as `origin-reflected`, not
  as trusting subdomains or `http://`. A pattern needs `$` at the end.
- `/boundary` (`(?![.\w:-])` after the name) passed with a backtick,
  which Safari accepts in host names; `/not-a-dot` (`(?!\.)`) passed with
  `_`, which every browser accepts. Both are tried only on pages that
  allow the site's own origin. (A first try at `/boundary` left `:` out
  of the class, so the optional port backtracked and `_` passed there too.)
- X needs a host with a subdomain (`api.example.com` becomes
  `apixexample.com`); the lab's `localhost` has none, so it's covered by
  unit test only.
- `origins="*"` with `supports_credentials` reflects the request's origin
  rather than sending `*`.
- Where an attacker's origin is allowed, the narrower findings (subdomains,
  `http://`) aren't reported for the same endpoint.
- An `http://` origin is tested only on HTTPS, where it's a downgrade.

Secrets in URLs:

- PHP with `session.use_trans_sid` adds `PHPSESSID` to relative links when
  the browser hasn't sent the cookie (PHP 8.4 deprecates it, but it still
  works); Tomcat adds `;jsessionid=` until it has seen the cookie. Both are
  reported as certain, the value matching the cookie set on the same
  response; the cookie-only twins aren't reported.
- The `method="get"` form is certain; the form with no method (GET, by
  default) is firm, since a script could submit it some other way; the POST
  form isn't reported.
- Signed in through the GET form, the finding is the one signing in made
  (the password in the URL the browser went to). Through the redirecting
  sign-in, it's `welcome.php`'s `password`.
- The reset link's `token` isn't reported: a single-use token in a link is
  how password resets work (`http.content.referer-leak` reports a page that
  sends one to other sites).
