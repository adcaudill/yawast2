# OWASP Juice Shop

[OWASP Juice Shop](https://github.com/juice-shop/juice-shop) v20.5.0, with
every challenge enabled (`NODE_ENV=unsafe`: in a container it otherwise
turns off those it calls potentially harmful), for checking what a
signed-in scan finds against the challenges Juice Shop defines. It isn't
part of CI: a scan takes about 20 minutes.

```sh
docker compose -f test/labs/juice-shop/compose.yaml up -d
python3 test/labs/juice-shop/setup.py                # registers scanner@juice-sh.op
python3 test/labs/juice-shop/probe.py path/to/yawast # scans, compares with expected.json
```

Juice Shop is at http://127.0.0.1:8681/. Its data is in memory: recreate the
container (`down`, `up -d`, `setup.py`) before a run you compare. The probe
also prints the challenges the scan's own requests solved: Juice Shop's
record of what it saw.

Juice Shop is a single-page app routed by the fragment (`#/search`), whose
forms send JSON from script: most of what it exposes is only reachable that
way. The audit that made this lab is what taught yawast to read such apps
(see the changelog): before it, a scan of Juice Shop made 559 requests,
found no forms and no injection points, and couldn't sign in.

## The challenges a scanner can find, and what's found

| Challenge | Where | Found as |
|---|---|---|
| Login Admin, Bender, Jim; Database Schema; User Credentials | `POST /rest/user/login` (email), `GET /rest/products/search?q` | `inject.sqli` (error-based) on both |
| NoSQL Manipulation; NoSQL DoS | `GET /rest/track-order/:id` (`$where`) | `inject.nosqli` and `inject.code` (the JavaScript MarsDB runs) |
| Successful RCE DoS; Occupy | `POST /b2b/v2/orders` (`orderLinesData`, notevil) | `inject.code` (whole value; esprima's errors), from the OpenAPI document Swagger UI embeds |
| SSTi | `POST /profile` (username, `#{...}`) | `inject.ssti`, on the page the form's redirect leads to |
| XXE Data Access | `POST /file-upload` (a complaint's `.xml` file) | `inject.xxe` (reads `/etc/passwd`), from the upload the complaint form's script sends (held) |
| DOM XSS | `#/search?q` | `inject.xss.dom` (executes; the other routes listed) |
| Reflected XSS | `#/track-result?id` | `inject.xss.dom` (executes; the payload has no slashes or quotes, and fits the 60 characters the server keeps) |
| Allowlist Bypass | `/redirect?to` (`includes` check) | `inject.redirect.open` |
| Email Leak | `/rest/user/whoami?callback` (JSONP) | `http.jsonp.callback` |
| Unsigned JWT | any authorized endpoint (jsonwebtoken 0.4.0) | `http.jwt.none-accepted`; `http.jwt.signature-not-verified` |
| CSRF | `/profile` (no token; the token cookie has no SameSite) | `http.csrf.missing-token` |
| Confidential Document; Deprecated Interface | `/ftp` (directory listing) | `http.files.directory-listing` |
| Exposed Metrics | `/metrics` | `http.files.metrics` |
| Error Handling | `/rest/...` (Express's stack traces) | `http.errors.detailed` |
| Exposed credentials | `main.js` (`testingUsername`, `testingPassword`) | `http.content.secret` (a username and a password in code) |
| Security Policy | `/.well-known/security.txt` | requested (`http.security-txt.invalid`: it has no Expires) |
| (security questions) | `#/register` | `auth.password-policy.kba` |

Also found: the API description at `/api-docs/`, cross-site WebSocket
hijacking on `/socket.io/`, the wildcard CORS policy, and the missing
security headers.

## What Juice Shop exposes that yawast has no check for

* **Stored XSS rendered in the browser** (Client-side XSS Protection,
  Server-side XSS Protection, API-only XSS, HTTP-Header XSS): the stored
  check fetches pages over HTTP; a single-page app shows what's stored by
  rendering JSON in the browser. Seeding, then rendering the app's routes in
  the instrumented browser, would find what reaches an HTML sink. Most of
  Juice Shop's also need a sanitizer bypass (sanitize-html 1.4.2), an
  admin-only page, or a header (`True-Client-IP`) the check doesn't seed.
* **Server-side request forgery** (SSRF): `/profile/image/url` fetches any
  URL. yawast has no general SSRF check: it needs a place the server's
  request can be seen (an out-of-band listener) or internal addresses that
  answer differently.
* **Access control**: another user's basket (View Basket), the admin section,
  deleting feedback, forging reviews and feedback, product tampering. These
  need two accounts and a model of who may do what.
* **Mass assignment**: registering with `"role": "admin"`, a free deluxe
  membership. A check could add privilege-looking fields to the site's JSON
  requests and read the response.
* **Default and weak credentials on the site's own sign-in** (Password
  Strength: admin123): yawast guesses passwords only for Tomcat's manager,
  to stay clear of lockouts.
* **Sensitive data in API responses**: password hashes (MD5) in `/api/Users`
  and `/rest/user/whoami?fields=password`, the application configuration
  at `/rest/admin/application-configuration`.
* **Files not at the usual paths**: `/encryptionkeys` (the JWT public key),
  `/support/logs` (access logs), and the `%2500` (poison null byte) bypass of
  `/ftp`'s extension allowlist (`package.json.bak%2500.md`). The wordlists
  are off by default; a null-byte bypass of extension allowlists would be a
  check of its own.
* **Vulnerable server components** named in an exposed manifest
  (`package.json.bak`): yawast checks the JavaScript a page loads, not a
  server's dependencies.
* **Business logic and anti-automation**: negative quantities, coupons, a
  CAPTCHA a script can solve, rate limits, zero-star feedback.

## Not tested, by design

* Data erasure (`POST /dataerasure`, whose `layout` reads any file): it
  deletes the account's data, so the safety filter holds it.
* Zip slip (overwriting a file), the YAML and XML bombs, and other denial of
  service.
* Two-factor sign-in, passkeys, OAuth, password resets through security
  questions, the chatbot's prompts, Web3, puzzles and steganography.
