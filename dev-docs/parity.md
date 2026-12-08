# Detection parity with yawast-ng

This tracks how yawast2's checks compare with
[yawast-ng](https://github.com/adcaudill/yawast-ng), check by check, so the
remaining work for detection parity is explicit. yawast-ng's list comes from
its documentation (`docs/checks.md`) and the 157 issue types defined in its
source (`yawast/reporting/enums.py`).

**Status key**

| | Meaning |
|---|---|
| ✅ | yawast2 detects this at the same level or better |
| 🟡 | Partially covered; the note says what is missing |
| ❌ | Not built yet |
| ➖ | Deliberately not ported; the note says why |

*Effort* (for ❌ and 🟡): **S** small, such as a YAML entry or a few lines in
an existing check; **M** a new check of moderate size; **L** substantial
infrastructure.

Last reviewed: 2026-12-05.

## Summary

| Area | ✅ | 🟡 | ❌ | ➖ |
|---|---:|---:|---:|---:|
| Injection and active testing | 20 | 0 | 0 | 0 |
| Response headers | 24 | 0 | 1 | 2 |
| Cookies | 10 | 0 | 0 | 0 |
| Response content | 13 | 0 | 0 | 0 |
| Files and paths | 21 | 1 | 0 | 0 |
| Server and application specific | 40 | 0 | 0 | 0 |
| TLS | 72 | 1 | 0 | 1 |
| DNS and network | 7 | 0 | 1 | 0 |
| Mail | 13 | 0 | 0 | 0 |
| Scanner capabilities | 16 | 0 | 1 | 0 |

yawast2 is ahead on everything it implements: injection detection is
substantially stronger, and the passive checks are tuned to reduce
yawast-ng's noise (see the notes below). The remaining gap is **TLS**, which
is now specified afresh rather than as a port of yawast-ng (see its section).

## Injection and active testing

| yawast-ng check | yawast2 | Status | Notes |
|---|---|---|---|
| SQL injection, error-based (MySQL, MSSQL, PostgreSQL, Oracle) | `inject.sqli` (error-based) | ✅ | Better: adds MariaDB, SQLite, and generic driver errors; only reports errors absent from the baseline; *certain* when the balanced form (`''`) is clean. yawast-ng's generic patterns ("syntax error", "database error") match ordinary page text. |
| Blind SQL injection, time-based | `inject.sqli` (time-based) | ✅ | Better: yawast-ng sends one `OR SLEEP(3)` request and reports if the response took 2.5s. That is unconfirmed, and `OR` can affect every row in an `UPDATE`/`DELETE`. yawast2 uses `AND` only, an escalating delay with controls, and skips slow baselines. Gap: no Oracle time payload (yawast-ng's `WAIT 3` is not valid Oracle syntax either); `DBMS_PIPE.RECEIVE_MESSAGE` would add it (**S**). |
| *(not in yawast-ng)* | `inject.sqli` (boolean-based) | ✅ | New in yawast2. |
| Reflected XSS | `inject.xss` | ✅ | Better: yawast-ng checks whether a fixed payload string appears in the response. yawast2 classifies 8 contexts and confirms by parsing the response for the injected element or attribute. |
| DOM-based XSS | `inject.dom.static`, `inject.dom.browser` (opt-in: `--enable`) | ✅ | Better: yawast-ng's version searched page JavaScript for source and sink patterns with no data flow, so it reported any page that used both. yawast2 has two checks. **Static analysis** (`internal/domtaint`, on by default) parses inline and same-origin scripts, skipping known libraries (Retire.js data). It tracks URL sources (location.hash/search/href, document.URL, referrer, window.name, the location object) through scope-resolved variables, string operations, decoding, and URL/URLSearchParams to HTML, script, attribute, and jQuery sinks, with sanitizers (encodeURIComponent, DOMPurify, numeric conversion) clearing taint. Its findings are `inject.xss.dom.flow` (low, tentative). **Browser** (`inject.dom.browser`, headless Chrome through chromedp, `--browser` to choose the executable) loads up to 25 pages with HTML, script, and URL payloads in the fragment (at load and on hashchange) and in query parameters. It hooks the sinks before page scripts run, and reports `inject.xss.dom` as certain when the payload executes, or firm when it reaches a sink intact but is blocked (by CSP, for example). Tested against Google's Firing Range: static analysis finds 26 of its 30 address-based pages; the misses are IE-only `URLUnencoded`, `location.pathname`, and two pages that navigate to their own URL. None of jQuery 1.12/3.7, Angular, React, Vue, lodash, Bootstrap, htmx, Alpine, DOMPurify, moment, or Google's analytics scripts produce a flow. The browser confirms what modern Chrome executes (the eval, Function, setTimeout, and redirect pages); Chrome percent-encodes `<` in fragments, so HTML sinks fed a raw `location.hash` are leads only. |
| Command injection | `inject.cmdi` | ✅ | Better: yawast-ng looks for `id`, `/etc/passwd`, or `win.ini` output from fixed payloads. yawast2's split-marker echo cannot be faked by reflection, covers `$()`/backticks/quote breakouts, and adds blind (time-based) detection. |
| Open redirect | `inject.redirect` | ✅ | New in yawast2. It probes parameters with redirect-like names (`url`, `next`, `return`, ...) and fields whose value is a URL or path, with a marker host under `.invalid` (never contacted). Payloads: an absolute URL, plus the protocol-relative (`//host`), backslash (`/\host`), and origin-prefix (`https://site@host`, `https://site.host`) bypasses. Confirmed by the `Location` header (resolved as a browser does), a meta refresh (with or without `url=`), or a script assigning the location. Finds all four of Firing Range's redirect pages. DOM-based redirects are `inject.redirect.dom` (browser, certain on navigation to the marker host) and `inject.redirect.dom.flow` (static). xenon scenarios `open-redirect` and `dom-xss`, with safe twins. |
| *(not in yawast-ng)* Path traversal and local file inclusion | `inject.path-traversal` | ✅ | New in yawast2. Relative and absolute paths to `/etc/passwd` and `win.ini`, filter bypasses (nested dots, encoded slashes, a null byte, `file://`), and `php://filter`; confirmed by the file's content, which the original response must not have. OS and PHP payloads follow the identified stack. xenon scenario `traversal-download`. On Java sites, `/WEB-INF/web.xml` from the application's root and one to four directories below it (a servlet's own lookups can't leave the application), with literal slashes in query strings so a Tomcat RewriteValve's CVE-2025-55752 is left to `apps.tomcat.rewrite`; validated on Tomcat with `getResourceAsStream` and `getRealPath` lookups and a canonical-path check in `test/labs/tomcat-rewrite`, xenon scenario `java-webinf-traversal`. |
| *(not in yawast-ng)* Server-side template injection | `inject.ssti` | ✅ | New in yawast2. Expressions multiplying two random numbers in eight syntaxes (Jinja2/Twig, FreeMarker/EL, ERB, Ruby/Pug, Spring EL, Thymeleaf, Razor, Smarty); the product must appear twice, with fresh numbers. xenon scenarios `ssti-preview`, `ssti-letter`. |
| *(not in yawast-ng)* CRLF injection (HTTP response splitting) | `inject.crlf` | ✅ | New in yawast2. Only parameters whose value shows up in a response header (a marker is appended first) get the payloads: CR LF, bare LF or CR, double-encoded, and U+560A U+560D (servers that truncate characters to bytes), each followed by a header of the scanner's. xenon scenario `crlf-lang`. |
| *(not in yawast-ng)* Injection points in URL path segments | `discovery.path-params`, `discovery.openapi` | ✅ | New in yawast2. Identifiers in crawled paths (numbers, UUIDs, 24- and 32-digit hex) and OpenAPI path parameters (whole segments) are `path` points, tested by every injection check; `/item/1` and `/item/2` are one point. xenon scenarios `path-sqli-item`, `api-sqli-openapi-path`. |
| *(not in yawast-ng)* Injection points in multipart and XML bodies | `discovery.crawl`, `discovery.render`, `discovery.openapi` | ✅ | New in yawast2. Multipart forms are sent as multipart (with a small text file for each file input; they were sent URL-encoded before), and captured or described multipart and XML requests become points. XML points are elements' text, spliced in at byte offsets so namespaces and formatting survive. xenon scenarios `multipart-sqli`, `api-sqli-openapi-xml`. |
| *(not in yawast-ng)* XML external entities (XXE) | `inject.xxe` | ✅ | New in yawast2. Once per XML request shape: a DOCTYPE with an external entity reading `/etc/passwd` or `win.ini`, used in an element. JSON requests are also sent as XML with the entity (content-type switching). In-band only (no out-of-band callbacks). xenon scenarios `xxe-stock-import`, `xxe-content-type`. |
| *(not in yawast-ng)* Password rules against NIST SP 800-63B-4 | `auth.password-policy` (browser) | ✅ | New in yawast2. Registration and password change forms (crawled, at the usual paths, and behind sign-in pages' registration links) are filled in the headless browser and passwords tried: 20 characters of every type (a length the form takes, twice, or it can't be judged), the shortest and longest taken (4 to 64), then at a length between them lowercase letters alone and with each other type, digits alone, a space, and a non-ASCII letter, typed key by key (so a maxlength cuts them). In the page every request but GETs is held, and a submitted password is one the page takes. Registrations are also sent to the server at intrusive, with an email address that isn't one (and a known account name), so no account is made; a password is refused when the page has a new message about it; if a strong password's page has no form, it stops. Password changes stay in the page. Also blocked paste, security questions, and password hints (not `autocomplete="off"`, which browsers ignore on password fields). Validated on Gitea (default and complex), Keycloak (no policy and strict), Django allauth, Devise, Joomla, and Moodle in `test/labs/password-policy`, which lists the accounts afterwards; xenon scenarios `password-policy-*`. |
| *(not in yawast-ng)* Regular expression denial of service (ReDoS) | `inject.redos` (intrusive) | ✅ | New in yawast2. Runs of letters, digits, or backslashes after a quote, ended by a character the pattern can't match, a little longer each time, in every parameter; a quoted option of backslashes in a form's `Content-Type` (python-multipart, CVE-2024-24762); and runs of spaces in `If-None-Match` (Rails, CVE-2023-22795; Express, CVE-2017-16119). Reported when the time grows exponentially with the length (or, for the header, at least as its square), a same-length control stays fast, and the slowest input is slow again; each response is kept near a second. Runs in its own phase, after the other active checks. Validated on Node, Python, Ruby 3.1, and the CVEs (and not on Ruby 3.2, Java 21, PHP, or Go, whose engines don't backtrack this way) in `test/labs/redos`; xenon scenarios `redos-username`, `redos-if-none-match`. |
| *(not in yawast-ng)* LDAP injection | `inject.ldap`, `auth.ldap-login` | ✅ | New in yawast2. Each parameter: `)(` appended must give an LDAP library's filter error where letters don't; from a value that finds an entry (the parameter's own, a configured username in a field named like one, or a letter and `*` where `*` finds something), `)(objectClass=*` and `)(!(objectClass=*)` must answer as the value and as no match (in an AND) or the other way about (in an OR), twice; or the value with its first letter as an RFC 4515 escape (`\61lice`) must find what it does, another letter's escape nothing, and its last letter as `*` what it does. Signed in (`--login-user`), `auth.ldap-login` signs in again, in fresh sessions, as the name without its last letter (must fail), with that letter as `*` (must succeed, twice), and with an escape (the sign-in request replayed when the form refuses a backslash): search-then-bind sign-ins answer every failure alike, so this is the only way to show them. Validated on PHP, ldap3, JNDI, ldapjs, go-ldap, and System.DirectoryServices.Protocols (each with an escaping twin), Moonraker 0.9.3 and 0.10.0, and Thunderdome 1.16.2 and 1.16.3 in `test/labs/ldap`; xenon scenarios `ldap-*`. |
| *(not in yawast-ng)* Insecure deserialization | `inject.deserialization` | ✅ | New in yawast2. Every cookie the site sets (any name or length), cookies given with `--cookie`, parameter values, and JSON and XML request bodies are decoded (URL encoding, base64, hex, gzip) and recognized: Java serialization, .NET BinaryFormatter, pickle, PHP serialize, Ruby Marshal, Json.NET `$type`, fastjson and Jackson types, tagged YAML, XStream and XMLDecoder XML (`inject.deserialization.input`). It is confirmed harmlessly (`inject.deserialization`): a string the page shows, changed to a random one as long, is shown; pickle runs `getattr(str, "upper")(marker)` and node-serialize a function returning a sum; a type renamed at random is named in the error (certain) or fails where a data change doesn't (firm); plain JSON gets random Jackson, Json.NET, and fastjson types, and fastjson a harmless class (created with autoType on, or after `java.lang.Class` caches it: the 1.2.47 bypass); Apache Shiro's rememberMe is tried with 40 published keys (CVE-2016-4437); and at intrusive, pickled `time.sleep`. Validated on Python, PHP, Java, Ruby, Node, and .NET apps and vulhub's pickle app, fastjson 1.2.24 and 1.2.45, Jackson 2.8.8, Shiro 1.2.4, and XStream 1.4.15 in `test/labs/deserialization`; xenon scenarios `deser-*` and `shiro-rememberme-default-key`. |
| User enumeration via password-reset responses | `auth.user-enum` (response) | ✅ | Better: yawast-ng needs `--pass_reset_page` and Selenium, and prompts interactively for a valid username. yawast2 finds reset *and login* forms by crawling (including forms rendered by JavaScript, through `discovery.render`) and tries configured and common usernames. Sign-in and reset screens with no HTML form, whose scripts send the credentials, are submitted once in the browser with a username that cannot exist. The request carrying it is captured (JSON or form body), and the candidates are replayed through it over HTTP, so timing still works. When a replay gets a different status than the browser did (a per-request token added by script), the screen is skipped with a note. |
| User enumeration via password-reset timing | `auth.user-enum` (timing) | ✅ | Better: interleaved samples with strict separation, on login and reset forms. |
| *(not in yawast-ng)* | `auth.user-enum` on login forms | ✅ | New in yawast2. |

## Response headers

| yawast-ng check | yawast2 | Status | Notes / effort |
|---|---|---|---|
| X-Powered-By present | `http.headers` | ✅ | Checked on every collected page; each value reported once. |
| HSTS header not sent | `http.headers` | ✅ | |
| HSTS weak: max-age below 180 days, 0, or missing | `http.headers` | ✅ | Not in yawast-ng. `http.headers.hsts.weak`. |
| Host header reflected in links or redirects (`Host`, `X-Forwarded-Host`) | `http.host-header` | ✅ | Not in yawast-ng. The target and up to seven crawled pages (password reset and account pages first), each header once per site. xenon scenario `host-header-recover`. |
| Web cache poisoning through unkeyed headers (`X-Forwarded-Host`, `X-Host`, `X-Forwarded-Server`, `X-HTTP-Host-Override`, `Forwarded`) | `http.cache-poisoning` | ✅ | Not in yawast-ng. Each probe uses its own cache-busting query parameter, so only the scanner's URL can be poisoned; pages showing cache headers are tried first (up to five). xenon scenario `cache-poisoning-news`. Request smuggling is deliberately not tested (risky against shared infrastructure). |
| Plain HTTP not redirected to HTTPS; site not served over HTTPS | `http.https` | ✅ | Not in yawast-ng. Requests `http://host/` (following redirects that stay on plain HTTP within the site) and reports content served without reaching HTTPS; an `http://` target with no HTTPS at all is `http.https.missing`. Default ports only. |
| Server banner version (Apache, nginx, IIS, Python, OpenSSL) | `http.headers`, `software.versions` | ✅ | Disclosure is reported for any versioned banner. Apache, nginx, IIS, PHP, OpenSSL, Python, and Perl versions are checked against the version data. |
| X-Pingback present | `http.headers` | ✅ | |
| X-Backend-Server present | `http.headers` | ✅ | |
| X-Runtime present (Rails) | `http.headers` | ✅ | |
| Via present | `http.headers` | ✅ | |
| X-AspNet-Version present | `http.headers` | ✅ | |
| X-AspNetMvc-Version present | `http.headers` | ✅ | |
| X-Frame-Options missing | `http.headers` | ✅ | Better: CSP `frame-ancestors` is accepted as equivalent. |
| X-Frame-Options `ALLOW-FROM` (obsolete) | `http.headers` | ✅ | |
| X-Content-Type-Options missing | `http.headers` | ✅ | |
| Content-Security-Policy missing | `http.csp` | ✅ | Better: yawast-ng only checks whether the header exists. `http.csp` (`internal/csp`) parses every page's policies: headers (several per header when comma-separated), `<meta>` elements, and report-only headers. A site with only a report-only policy gets `http.csp.report-only` instead of "missing". Each policy is evaluated with CSP Level 3 semantics: the `default-src` fallback, `script-src-elem`/`-attr`, nonces and hashes cancelling `'unsafe-inline'`, and `'strict-dynamic'` ignoring host and scheme sources. With several policies, a weakness counts only if every policy has it, since all of them apply. Findings, at most low because a bypassable policy is no worse than none: no script restriction, effective `'unsafe-inline'`, wildcard and scheme sources, allowlisted hosts with known bypasses (AngularJS hosts and package CDNs, JSONP endpoints, user-content domains; path-restricted sources are exempt), missing `base-uri` on nonce-based policies, a short nonce, or a nonce reused between two responses (checked with one extra request). Syntax mistakes browsers accept silently are reported too: unquoted keywords, missing semicolons, unknown directives, `'none'` with other sources, malformed nonces and hashes, duplicate directives, and directives a `<meta>` policy cannot set. Info: `'unsafe-eval'`, unrestricted `object-src`, deprecated directives. Each weakness is reported once per site, with the number of pages that have it. Each distinct policy (nonces masked) is an `http.csp` observation classed as strict, allowlist, weak, or no script restriction. On real sites: LinkedIn, Reddit, and YouTube rate strict, GitHub allowlist; Facebook and Instagram allowlist Google's and Facebook's JSONP hosts; NYTimes, Apple, Dropbox, Cloudflare, and Mozilla allow inline script. xenon scenarios `csp-weak` and `csp-strict`. |
| Referrer-Policy missing | `http.headers` | ✅ | |
| Permissions-Policy missing | `http.headers` | ✅ | Accepts the older Feature-Policy header. |
| X-XSS-Protection present (deprecated) | `http.headers` | ✅ | Better: `X-XSS-Protection: 0`, the recommended value, is not reported. |
| Public-Key-Pins missing | none | ➖ | HPKP was removed from browsers; recommending it would be wrong. |
| HSTS preload status (Chromium list) | `http.hsts.preload` | ✅ | Opt-in, as yawast-ng did: asks hstspreload.org's status API for the registrable domain (sending it to a third party, hence opt-in), recorded as an `hsts.preload` observation. |
| Duplicate headers | `http.response` | ✅ | Better: only headers that must be unique, and only when the copies conflict. yawast-ng reported any repeated header, such as `Cache-Control`, that legitimately repeats. |
| CORS `Access-Control-Allow-Origin: *` | `http.cors` | ✅ | Better: also sends origins to every page and reports those allowed with credentials: a random foreign one and `null`, and three look-alikes an attacker can register (a prefix match, a suffix match, and a subdomain pattern not anchored at the end; high severity); any subdomain, and, on HTTPS, the site over `http://` (low). Validated on Express's `cors`, Flask-CORS, and nginx in `test/labs/urls`. xenon scenarios `cors-reflected`, `cors-prefix-match`, `cors-http-origin`. |
| Cache-Control missing, or missing no-cache / no-store / private, or `public` | `http.response` | ✅ | Consolidated as `cache-control.cookie-cacheable`: a response that sets a cookie but can be stored by shared caches (missing `no-store`/`private`, or `public`). yawast-ng reported every page, which was mostly noise. |
| Expires missing / in the future, Pragma no-cache missing | `http.response` | ➖ | Superseded by `Cache-Control` (RFC 9111); the case that matters is covered by `cache-control.cookie-cacheable`. |
| Content-Type missing / no charset | `http.response` | ✅ | Better: a `<meta charset>` in the page counts as a declaration. |

## Cookies

| yawast-ng check | yawast2 | Status | Notes / effort |
|---|---|---|---|
| Secure flag missing | `http.cookies` | ✅ | |
| HttpOnly flag missing | `http.cookies` | ✅ | |
| SameSite missing | `http.cookies` | ✅ | |
| SameSite=None | `http.cookies` | ✅ | |
| Secure flag set over plain HTTP (ignored by browsers) | `http.cookies` | ✅ | Reported once per site, listing the cookies. |
| SameSite=None without Secure (rejected by browsers) | `http.cookies` | ✅ | |
| F5 BIG-IP cookie decodes to an internal IP | `http.cookies` | ✅ | All four encodings (IPv4, IPv6, and route-domain variants); encrypted cookies are ignored. |
| `__Secure-` / `__Host-` prefix requirements not met (browsers reject the cookie) | `http.cookies` | ✅ | Not in yawast-ng. Secure, HTTPS, and for `__Host-` no Domain and Path=/. xenon scenario `cookie-prefix`. |
| Session cookie with a Domain attribute (shared with subdomains) | `http.cookies` | ✅ | Not in yawast-ng. Session-like names only. xenon scenario `cookie-domain`. |
| Forms without anti-CSRF tokens | `http.csrf` | ✅ | Not in yawast-ng. Only when a session-like cookie lacks SameSite=Lax/Strict; sign-in forms and search boxes are left out; one finding per site listing the forms (tentative). xenon scenario `csrf-forms`. |

## Response content analysis

| yawast-ng check | yawast2 | Status | Notes / effort |
|---|---|---|---|
| Detailed error messages (stack traces, framework errors) | `http.errors` | ✅ | Same rules (augustd/burp-suite-error-message-checks, embedded with permission). Better: also analyzes server errors triggered by probes; reports one finding per distinct error with a response count, not one per page; matches the most specific rule per platform; skips JavaScript, CSS, inline scripts, and binary content; and adds word boundaries to WebSEAL codes so they stop matching hashes. |
| Insecure (`http://`) links on HTTPS pages | `http.content` | ✅ | Better: reports mixed content (subresources, marked active or passive) and forms that submit over HTTP. Plain navigation links to `http://` are not flagged, since they load nothing into the page. |
| Internal IP address in responses | `http.content` | ✅ | Private addresses in bodies and headers. Version strings are excluded, as are neighbors when the target itself is on a private network. |
| Internal IP via HTTP/1.0 request without Host | `http.no-host` | ✅ | Requests `/` and up to three crawled directories without their trailing slash (the classic IIS redirect leak); checks Location, Content-Location, other headers, and the body. Sent through `--proxy` in a CONNECT (or SOCKS5) tunnel, so the request arrives unmodified and is logged by intercepting proxies. |
| External JavaScript without SRI | `http.content` | ✅ | |
| Third-party scripts used (informational) | `js.libraries` | ✅ | A `third-party.scripts` observation lists every script loaded from another origin, and the origins. |
| Vulnerable JavaScript libraries (RetireJS) | `js.libraries` | ✅ | Better: a faithful port of Retire.js matching (uri, filename, filecontent, filecontentreplace, hash, version comparison, `excludes`, hash-lookalike filter) on the current `jsrepository-v5.json`. Same-origin scripts are checked by content; third-party scripts by URL only, so the scan never requests other hosts. Severity follows the worst vulnerability; evidence lists identifiers and the first fixed version. |
| Secrets in responses: private keys, cloud and SaaS tokens, webhooks, connection strings with passwords | `content.secrets` | ✅ | Not in yawast-ng. Final phase, over every collected page, the site's scripts (`facts.Scripts`, shared by `js.libraries`), and source maps. Patterns with fixed prefixes and lengths; documentation placeholders and low-entropy values are dropped. High (`http.content.secret`) for credentials usable on their own; low (`http.content.api-key`) for Google API keys and AWS access key IDs. Values are masked in the finding and in its evidence. Pages another check reported (an exposed .env) are skipped. xenon scenario `secret-in-script`. |
| Secrets in URLs: passwords, session IDs, tokens, keys, emails, card numbers | `http.urls` | ✅ | Not in yawast-ng. Sign-in forms submitted with GET (`auth.password.in-url`, certain when `method="get"`, firm with no method but an action; a form with neither is left to scripts), and the password seen in a URL while signing in (`auth.login`, and `discovery.render`'s scripted sign-ins). Session IDs (`auth.session.in-url`): a session cookie's value (anywhere, other sites included), usual session parameters with generated values, ASP.NET cookieless paths. Tokens, keys, JWTs, CSRF tokens, emails, and Luhn-valid card numbers (`http.content.sensitive-url`), on the site only. Validated on PHP's `use_trans_sid`, Tomcat's URL rewriting, and PHP sign-in forms in `test/labs/urls`. xenon scenarios `session-in-url`, `password-get-form`, `api-key-in-url`. |
| Published JavaScript source maps | `js.source-maps` | ✅ | Not in yawast-ng. From the script's `sourceMappingURL` comment or `SourceMap` header, or guessed at the script URL plus `.map`; up to 50 requests; one finding per site, counting maps and sources with content. xenon scenario `source-map`. |
| JSON Web Tokens: alg `none`, common HMAC secrets, no expiry | `http.jwt` | ✅ | Not in yawast-ng. Only tokens the site issues or uses (cookies, JSON responses, captured API request headers), not sample tokens in pages; about 70 common secrets tried offline. xenon scenarios `jwt-weak-secret`, `jwt-alg-none`. |
| *(not in yawast-ng)* ViewState without a MAC, and unencrypted JSF state | `http.viewstate` (passive) | ✅ | New in yawast2. ASP.NET `__VIEWSTATE` in pages' forms, unencrypted (`FF 01`), parsed as Microsoft's ObjectStateFormatter writes it: nothing after the state means no MAC (certain), 20 to 64 bytes are the MAC; where Microsoft's layout doesn't fit, Mono's (zero padding to the end, firm). JSF `javax.faces.ViewState` and `jakarta.faces.ViewState` that decode, after gunzip, to a Java serialized object (certain). Validated on WebForms under Mono (with and without a MAC, and encrypted), MyFaces 2.2 and Mojarra 2.1 and 2.2 (client-side state with and without encryption, and server-side) in `test/labs/viewstate`; Microsoft's format against published and hand-built states in the unit tests; xenon scenarios `viewstate-no-mac`, `jsf-viewstate-unencrypted`. |
| *(not in yawast-ng)* Sensitive data sent to third parties | `privacy.leaks` (browser) | ✅ | New in yawast2. Up to 20 pages (the target, the sign-in page, then pages with tokens in their URLs, code that sends to third parties, and sensitive fields) are loaded in the headless browser with every request captured: XHR, fetch, beacons, pixels, navigations, and WebSocket messages, bodies included. Made-up values are typed into fields by their meaning (email, phone, name, address, date of birth, username, government ID, card and bank numbers, health information, password), an error is raised where an error reporting library is loaded, and the page is left (so libraries send what they hold). Requests to other sites, or to a known vendor's endpoint on any host, are decoded (URL encoding, query strings, JSON, base64, gzip, zlib, deflate, lz-string) and searched for the values, escaped and SHA-256 hashed, and for the scan's own password, session, URL tokens, and storage tokens; requests carrying the scan's own secrets are answered in the browser. Rules by kind: credentials (critical), secrets and sensitive data (high), personal data (low); hashed identifiers are observations. Automation is hidden from the page (`navigator.webdriver`, client hints), as analytics stop sending for automated browsers. Validated on PostHog, Sentry, Segment, Mixpanel, Datadog RUM, rrweb, and GA4, misconfigured and configured privately, in `test/labs/privacy`; xenon scenarios `privacy-*`. |

## Files and paths

| yawast-ng check | yawast2 | Status | Notes / effort |
|---|---|---|---|
| phpinfo() pages | `discovery.files`, `discovery.phpinfo` | ✅ | Better: `discovery.files` probes the well-known paths (also `version.php` and `x.php`). `discovery.phpinfo` (analysis phase, after the crawl) recognizes phpinfo() output on every crawled page, whatever its name, and requests linked paths named like phpinfo pages that the crawl's budget left unfetched. Recognition needs the phpinfo() title, or the version banner with phpinfo()'s table structure, so a page that only mentions "PHP Version 8" does not match. The evidence lists what the page discloses: PHP version, system, server API, loaded php.ini, document root, server address, `disable_functions`, `open_basedir`, `allow_url_include`/`allow_url_fopen`, `display_errors`, `expose_php`, and the names (never the values) of environment variables that look like secrets. xenon scenario `phpinfo-linked`. |
| Git metadata | `discovery.files` | ✅ | Content-confirmed `/.git/config` and `/.git/HEAD`. |
| Subversion metadata | `discovery.files` | ✅ | `/.svn/entries`, `/.svn/wc.db`. |
| Mercurial, Bazaar, CVS metadata | `discovery.files` | ✅ | |
| Apache `/server-status`, `/server-info` | `discovery.files` | ✅ | |
| .env files | `discovery.files` | ✅ | Not in yawast-ng. |
| API descriptions: OpenAPI and Swagger specifications, Swagger UI | `discovery.files` | ✅ | Not in yawast-ng. Info: `http.files.api-description`, with the specification version and API title. Ten specification paths (JSON and YAML; HTML rejected), then three Swagger UI paths. Swagger UI pages (probed or crawled) are followed to the documents they show: the url in the page, its `swagger-initializer.js`, or springdoc's `swagger-config` (xenon scenarios `swagger-ui-spec`, `api-sqli-swagger-ui`). The specification's GET and POST operations become injection points (`discovery.openapi`, recorded as an `openapi` observation): xenon scenarios `openapi-spec`, `api-sqli-openapi-query`, `api-sqli-openapi-json`. |
| security.txt (RFC 9116): missing, expired, or without Contact or Expires | `http.security-txt` | ✅ | Not in yawast-ng. `/.well-known/security.txt`, then `/security.txt`; text/plain only. Missing is info, expired low. xenon scenario `security-txt-expired`. |
| Credential files and private keys (`.htpasswd`, `.git-credentials`, `.aws/credentials`, `.vscode/sftp.json`, `.npmrc`, `.docker/config.json`, SSH keys) | `discovery.files` | ✅ | Not in yawast-ng. Confirmed by content; HTML responses are rejected. |
| .DS_Store | `discovery.ds-store`, `discovery.ds-store.crawled` | ✅ | Beyond yawast-ng: the files are parsed, and each finding lists the file and folder names recorded (folders are recognized by their Finder view settings). Folders are followed to their own `.DS_Store`, up to 3 levels and 50 files per check. Names found from the root seed the crawl, so unlinked pages are analyzed and tested. After the crawl, every crawled directory not already checked is checked too, which matches yawast-ng. The parser treats input as untrusted: offsets are bounds-checked, work is capped, and it is fuzz-tested. |
| nginx status page | `discovery.files` | ✅ | `/nginx_status`, `/status`. |
| crossdomain.xml / clientaccesspolicy.xml | `discovery.files` | ✅ | Reported only when the policy allows any domain; a restrictive policy is not a finding. |
| sitemap.xml (informational) | `discovery.sitemap` | ✅ | Recorded as `sitemap` and `robots.txt` observations. Beyond yawast-ng: reads `Sitemap:` directives in robots.txt as well as `/sitemap.xml` and `/sitemap_index.xml`, follows sitemap indexes, and handles gzip and text sitemaps. HTML pages served at those paths are ignored. It never fetches sitemaps on other hosts. Listed pages seed the crawler with a sample spread across directories, and the query parameters of every listed URL become injection points, so pages nothing links to still get tested. robots.txt `Allow` and `Disallow` paths (often admin, staging, or backup areas) seed the crawler too. Wildcard rules are cut at the wildcard, and paths that turn out not to exist are dropped. |
| WS_FTP.LOG | `discovery.files` | ✅ | |
| readme.html, RELEASE-NOTES.txt, CHANGELOG.txt, license.txt | `discovery.files` | ✅ | WordPress readme and license, Tomcat release notes, Drupal changelog. Each one found is reported. |
| Trace.axd, elmah.axd (ASP.NET) | `discovery.files` | ✅ | |
| Backup files (`.bak`, `~`, `.old`, ... of crawled pages) | `discovery.backups` (opt-in: `--enable`) | ✅ | Beyond yawast-ng. For each crawled page it tries 10 suffixes, 2 extension replacements, Emacs `#name#`, Vim `.name.swp`, `.gz`, and `.zip`. It also tries archives of each crawled directory (`/admin.zip`) and site archives and SQL dumps in the web root. Archives, swap files, and dumps are confirmed by file signature or dump content. A copy must differ from the page itself (servers that execute `page.php.bak` or ignore the suffix) and from the site's response to random names of the same form (soft 404); both comparisons ignore dynamic content. Source-code markers separate source disclosure (medium) from a plain copy (low). |
| Common files wordlist (14,405 paths, `--files`) | `discovery.wordlist.files` (opt-in: `--enable`) | ✅ | Same list, plus custom lists via `--files-wordlist`. Better than yawast-ng: soft-404 responses (2xx for missing content) are recognized by comparing against random names with the same extension. Hits feed the crawl, so their pages get passive checks and their links and forms are tested. Only hits that nothing links to, and that no other check already reported, become findings. The search stops after 250 hits, with a note, if the site seems to answer every path. |
| Common directories wordlist (21,332 paths, `--dir`) | `discovery.wordlist.dirs` (opt-in: `--enable`) | 🟡 | Same machinery as the files wordlist; custom lists via `--dirs-wordlist`. Missing: yawast-ng's `--dirrecursive` (search inside found directories) and `--dirlistredir` (report redirects). Found directories are crawled instead. **S** |
| Directory listing enabled | `http.directory-listing` | ✅ | Not in yawast-ng as a check: it only reported directories that answered. Recognizes listings from Apache, nginx, lighttpd, IIS, Tomcat, Jetty, Python, Node serve-index, and Go by their generated markup, not by prose. Checks every collected page and wordlist hit, and requests up to 100 unfetched directories of crawled pages, shallowest first. |
| *(not in yawast-ng)* Alias traversal (nginx off-by-slash) | `http.alias-traversal` | ✅ | New in yawast2. Unless the stack rules nginx out: for each directory prefix of the site's files (pages, the resources they load, and static files they link to; static first, up to 20), a known file with "." after the prefix (`/static./css/app.css`), served only where the location is matched without its slash onto an alias with one; then the parent, through "../" and the alias directory's name (the location's, or a usual one): certain when read back, firm otherwise. A random directory in its place must not serve the file. Validated on nginx (the off-by-slash named like the location, renamed, and unguessable; the fixed and slashless aliases; root; a single-page app's fallback) in `test/labs/nginx-alias`; xenon scenario `nginx-alias-traversal`. |
| Special 404 pages disclosing server info | `discovery.files` | ✅ | Reported from the random-path requests already made for soft-404 detection (nginx, Apache, Tomcat, IIS, Jetty, lighttpd, OpenResty, Werkzeug). |

## Server and application specific

"Outdated" checks use [adcaudill/current_versions](https://github.com/adcaudill/current_versions),
embedded in the binary (refreshed weekly by a workflow) and overridable with
`--versions latest|<file>|<url>`. Each report records the data's origin and
hash. Banners showing a distribution package (e.g. `(Ubuntu)`) are reported as
*tentative*, since distributions backport fixes without changing the version.

| yawast-ng check | yawast2 | Status | Notes / effort |
|---|---|---|---|
| Apache outdated | `software.versions` | ✅ | Better: lines no longer maintained (e.g. 2.2) are reported as *unsupported* (high), separately from *outdated* (medium). |
| Apache module listing / OpenSSL module version | `http.headers`, `software.versions` | ✅ | Better: yawast-ng reported the OpenSSL version only as exposed. The banner disclosure finding now lists every component (`components`: server, modules, runtimes). OpenSSL, Perl (including the `Perl/v5.30.0` form), Python, and PHP module tokens are checked as outdated or unsupported. That data comes from endoflife.date via current_versions and updates automatically. `-fips` OpenSSL builds and distribution banners are tentative, because vendors backport fixes. Apache-only modules (mod_perl, mod_wsgi, mod_jk, Passenger) have no release-line data and are listed but not judged. |
| nginx outdated | `software.versions` | ✅ | Better: both maintained lines (mainline and stable) are checked for missing patches, and older lines are unsupported. yawast-ng compared stable servers against mainline. |
| IIS outdated | `software.versions` | ✅ | Follows the data, which lists IIS 7.0–10.0 as current for their Windows releases. |
| PHP version disclosed / outdated | `software.versions` | ✅ | From X-Powered-By and Server module tokens. End-of-life lines (anything not listed in the data) are reported as unsupported. |
| ASP.NET / ASP.NET MVC outdated | `software.versions` | ✅ | From X-AspNet-Version and X-AspNetMvc-Version. |
| ASP.NET debugging enabled (`DEBUG` verb) | `apps.aspnet` | ✅ | Runs only on ASP.NET sites (version headers, session cookie, ViewState, .aspx pages). The DEBUG request goes to an .aspx page when one is crawled. A server that answers an unknown verb the same way is not reported. |
| ASP.NET handler enumeration | `apps.aspnet` | ✅ | Random names with .aspx, .ashx, .asmx, .soap and .rem, reported as one finding that lists the mapped handlers. .rem and .soap mean .NET Remoting. |
| Telerik RadAsyncUpload enabled | `apps.telerik` | ✅ | From same-origin `Telerik.Web.UI.WebResource.axd` scripts on crawled pages; asks the handler only whether it is registered. |
| Tomcat version (invalid verb, 404 page, 406 response) | `discovery.tomcat-version`, `software.versions` | ✅ | The same probes: an unknown verb, an unsatisfiable `Accept` (406), and a missing .jsp. The bodiless POST to the root is sent only at `--level intrusive`. The .jsp name is fixed per host, so findings are stable. Error pages feed the version check (outdated or unsupported), and the banner is reported as version disclosure, with the probe that found it. |
| Tomcat outdated | `software.versions` | ✅ | From Tomcat default error pages (crawled 404s and the soft-404 probes). Lines mapped elsewhere in the data (10.0 → 10.1) or absent (8.5) are unsupported. |
| Tomcat examples application | `discovery.files` (`app.tomcat.examples`) | ✅ | New: its Sessions Example, reported when deployed. |
| Tomcat Manager / Host Manager exposed | `discovery.files` | ✅ | Better: only a login prompt (401) or the console itself (200) is reported. A 403 (remote access refused, Tomcat's default) is not, though its page also mentions tomcat-users.xml. |
| Tomcat Manager weak password | `apps.tomcat.manager-password` (intrusive) | ✅ | Fixed: yawast-ng sent the credentials without the `Basic` scheme, and to the site root rather than the Manager, so it could not succeed. Tries default and documented example accounts on the Manager and Host Manager. Only consoles that identify as Tomcat are tried, never other Basic logins. At most four attempts per username, below the lockout threshold of Tomcat's default LockOutRealm. |
| *(not in yawast-ng)* Apache httpd path traversal (CVE-2021-41773, CVE-2021-42013) | `apps.apache.traversal` | ✅ | New in yawast2. Unless the stack rules Apache out: ".." encoded as 2.4.49 (`.%2e`) and 2.4.50 (`%%32%65`) fail to catch, from the stock aliases (`/cgi-bin/`, `/icons/`; the document root is refused). First a POST to `/bin/sh` through `/cgi-bin/` whose body echoes the sum of two random numbers (code execution with mod_cgi), then a GET of `/etc/passwd` (file read without it); never a GET of `/bin/sh`. One finding per site. Validated on 2.4.49, 2.4.50, and 2.4.51, with and without mod_cgi and as shipped, in `test/labs/apache-traversal`; xenon scenario `apache-cgi-traversal` (2.4.49 only: Go's server refuses 2.4.50's malformed escape). |
| *(not in yawast-ng)* Apache httpd mod_proxy SSRF (CVE-2021-40438) | `apps.apache.proxy-ssrf` | ✅ | New in yawast2. Unless the stack rules Apache out: on the target and up to 29 paths under other first segments, `?unix:` with a 4,096-character socket path (never shorter: Apache caches a short one as a socket, and later visitors get 502s), `|`, and another page of the site itself: another page in the section, or a path that doesn't exist there (the backend's 404), so the answer is the same whether Apache opens a new connection or reuses a pooled one (which only takes the path). The response must be that page's; a same-length `unyx:` control must be the page's own. A third party's URL, as in the published proofs of concept, left visitors getting that party's 403s from the pooled connection; the site's own leaves them correct (checked after repeated scans). Validated on 2.4.48 (the whole site and one prefix proxied) and 2.4.49 in `test/labs/apache-proxy`; xenon scenario `apache-proxy-ssrf`. |
| Tomcat PUT RCE (CVE-2017-12615/12617) | `apps.tomcat.put` (intrusive) | ✅ | Fixed: yawast-ng's JSP printed an unquoted token, which fails to compile. Tomcat's compile-error page echoes the source, so its check passed whether or not code ran. The new JSP prints a random marker reversed, so only execution produces it. Tries the trailing-slash, trailing-space, and `::$DATA` variants in the root and up to four Tomcat app directories, only on sites showing Tomcat. The file is left as evidence, with a fixed name per directory so rescans overwrite it. |
| *(not in yawast-ng)* Tomcat partial PUT session deserialization (CVE-2025-24813) | `apps.tomcat.partial-put` (intrusive) | ✅ | New in yawast2. For each application with a page that starts a session (a crawled page that set `JSESSIONID`, up to four, by the cookie's path), a partial PUT (`Content-Range`) to `/<context>/<random>/session` writes an inert Tomcat session (times, flags, and its ID: Long, Integer, Boolean, and String, no attributes) to `.<random>.session` in the work directory, where a FileStore looks; the page requested with the ID `.<random>` must then start no new session, while IDs with no file do, before and after. The PUT itself fails (409: no such directory) after the file is written; a stored resource would be deleted. The session lasts a minute. Validated on 9.0.98, 10.1.34, and 11.0.2 (found) and 9.0.99, 10.1.35, and 11.0.3, writes off, partial PUT off, and sessions in memory (not) in `test/labs/tomcat`. |
| *(not in yawast-ng)* Tomcat RewriteValve traversal (CVE-2025-55752) | `apps.tomcat.rewrite` | ✅ | New in yawast2. On Java sites, each GET query parameter gets `%2e%2e/` one to four times, then `WEB-INF/web.xml;` (the `;` makes Tomcat drop a suffix the rule adds), and must return a deployment descriptor the page doesn't otherwise show; the same path with plain `../`, which Tomcat normalizes before its `/WEB-INF/` check, must not (else it's the application's own traversal). Stops at the first. Validated on 9.0.108, 10.1.44, and 11.0.10 with three rule shapes (found at their depths) and their fixes, a rule allowing only safe characters, and an application's own traversal (not) in `test/labs/tomcat-rewrite`; xenon scenario `tomcat-rewrite-traversal`. CVE-2025-55754 (escape sequences in Tomcat's console log) isn't tested: it only shows on the server's console. |
| Tomcat Windows CGI RCE (CVE-2019-0232) | `apps.tomcat.cgi` | ✅ | Fixed: yawast-ng sent `?dir`, which passes `dir` to the script as an argument. The exploit needs `?&dir`, where `&` starts a second command. Sends `?&ver` (prints the Windows version) to batch scripts under cgi-bin: crawled ones plus common names in each Tomcat app directory, only on sites showing Tomcat. Confirmed against the script's normal output. |
| Struts sample files | `discovery.files` | ✅ | yawast-ng's six sample paths, confirmed by content. The requested path is ignored when matching, so a not-found page that echoes it does not count. |
| PHP-FPM RCE (CVE-2019-11043) | `apps.php-fpm` (opt-in, intrusive) | ✅ | Only the public PoC's detection step (phuip-fpizdam), never its exploit step: a newline in PATH_INFO, with query strings of 1500 to 1950 bytes, crashes a vulnerable worker, so nginx returns 502. A hit must repeat, and the same request without the newline must not fail, which rules out an overloaded server. Opt-in, as yawast-ng's `--php_page` was, because detection crashes workers. Runs only on nginx + PHP sites, on up to three PHP pages: crawled `.php` pages, then `index.php` at the root and in each crawled directory (front controllers behind clean URLs), as yawast-ng did. `--php-page` (yawast-ng's `--php_page`) names a script to test first, and lifts the nginx + PHP requirement, since the user asked for that page. The affected PHP lines are end of life, so `software.versions` reports them anyway. |
| Rails file disclosure (CVE-2019-5418) | `apps.rails` | ✅ | Probes up to five HTML pages that Rails served (X-Runtime, Rails session cookie, CSRF meta tag), rather than only URLs ending in "/". Pages that already contain a passwd line are skipped. |
| WordPress version detection / outdated | `software.versions` | ✅ | From the generator meta tag, the feed generator, and readme.html. |
| WordPress user enumeration via wp-json | `apps.wordpress` | ✅ | Finds the WordPress base, including installs in a subdirectory, from wp-content and wp-includes links. Tries `/wp-json/wp/v2/users`, then `?rest_route=`, and author archives (`?author=N`), each reported as one finding listing the users. The usernames are tried on sign-in forms by `auth.user-enum`. Validated in `test/labs/wordpress`. |
| WordPress plugin local path disclosure | `apps.wordpress` | ✅ | yawast-ng's list of plugin files that fail when requested directly, with files that fail in current plugin releases added. PHP errors are matched as HTML and as text (the official Docker image), warnings included. |
| Jira detected / version | `discovery.files` | ✅ | `/secure/Dashboard.jspa` and `/jira/secure/Dashboard.jspa`; version and build in evidence data. |
| Jira open user registration | `discovery.files` | ✅ | |
| Werkzeug debugger console | `discovery.files` | ✅ | Not in yawast-ng. `/console`, Python sites; the evidence records `EVALEX_TRUSTED` (true: no PIN). |
| Spring Boot Actuator sensitive endpoints | `discovery.files` | ✅ | Not in yawast-ng. `/actuator` listing env, heapdump, and similar; `/actuator/env`; Spring Boot 1 `/env`. |
| Symfony profiler | `discovery.files` | ✅ | Not in yawast-ng. `/_profiler/`, `/app_dev.php/_profiler/`. |
| Laravel Ignition able to execute commands (CVE-2021-3129 precondition) | `discovery.files` | ✅ | Not in yawast-ng. `/_ignition/health-check`. |
| GraphQL introspection enabled | `http.graphql` | ✅ | Not in yawast-ng. Probes `/graphql`, `/api/graphql`, `/v1/graphql`, `/graphql/v1`, `/query`, `/graphql/batch`, and crawled URLs ending in `graphql`, with a minimal introspection query (POST, in an array for batch-only endpoints, then GET). Reported once per site, other endpoints listed; each endpoint is a `graphql` observation. An error counts as "introspection disabled" only when it mentions introspection or `__schema`, since some servers answer unknown paths with GraphQL-style errors. The schema's query fields become injection points (String and ID arguments, as variables; tested at the safe level, since queries are read-only; mutations are never sent): xenon scenarios `graphql-introspection`, `graphql-sqli`. |
| *(not in yawast-ng)* GraphQL configuration | `http.graphql` | ✅ | New in yawast2. On each endpoint (a server answering every common path the same is checked once): field suggestions for misspelled common field names, reported only with introspection off (`http.graphql.suggestions`); an IDE at the endpoint or the usual paths, recognized by its page (GraphiQL, Playground, Apollo Sandbox and Explorer, Altair, Voyager: `http.graphql.ide`); an array of two operations answered as two results (`http.graphql.batching`); and `mutation { __typename }`, which runs no resolver, run from a form post, multipart, text/plain, or GET (`http.graphql.csrf`, certain when the site sets cookies). 100 aliases in one operation are recorded with the endpoint. Validated on Apollo Server 5 (production, hardened, and development), GraphQL Yoga 5 (defaults, and with its CSRF plugin), express-graphql, graphene-django (with and without `csrf_exempt`, and its batch view), and Strawberry in `test/labs/graphql`; xenon scenarios `graphql-suggestions`, `graphql-ide`, `graphql-batching`, `graphql-csrf`. |
| Administration consoles: phpMyAdmin, Adminer, Jenkins, Grafana, Kibana, Solr | `discovery.files` | ✅ | Not in yawast-ng. Low (`app.admin-panel`, product and version in the evidence) for a reachable login page; the Jenkins script console without sign-in is critical (`app.jenkins.script-console`), Solr's admin API without authentication high (`app.solr.admin-unauthenticated`). xenon scenarios `admin-phpmyadmin`, `jenkins-script-console`, `solr-admin`. |
| Rails development info pages (`/rails/info`) | `discovery.files` | ✅ | Not in yawast-ng. xenon scenario `rails-info`. |
| Framework debug mode: Django, Rails, Symfony, Laravel, Werkzeug | `apps.debug-mode` | ✅ | Not in yawast-ng. Final phase, over pages, the soft-404 probes' not-found pages (Django's debug 404 shows on any unknown path), and server errors from active checks; responses another check reported are skipped. xenon scenario `django-debug`. |
| WAF detection (Cloudflare, Incapsula) | `http.waf` | ✅ | Better: also Akamai, Sucuri, F5 BIG-IP ASM, Barracuda, FortiWeb, ModSecurity, and the CloudFront, Azure Front Door, and Fastly CDNs. Passive: uses headers and cookies only. Recorded as `technology` observations (category `waf`, `cdn`, or `waf/cdn`), not findings. |
| HTTP methods: PROPFIND, TRACE, OPTIONS enumeration | `http.methods` | ✅ | Better: TRACE is confirmed by a marker header echoed back, and WebDAV by a 207 Multi-Status response. |
| *(not in yawast-ng)* Files written with PUT | `http.put` (intrusive) | ✅ | New in yawast2 (moved out of the opt-in `http.methods.probe`, which tried only the target's directory). In the target's directory, the root, and crawled directories (named like uploads, files, or webdav first, then the shallowest; up to 20), a text file with a random name and a random string is PUT, requested, and deleted; only a server that serves the string back is reported (one that answers 201 or echoes the body isn't), once per writable directory and not for those under it, at the directory's URL. Validated on nginx `dav_methods` and Apache `mod_dav` (writable, behind a password, and as shipped), Tomcat's `readonly=false`, and servers that claim success without storing, in `test/labs/put`; xenon scenario `put-writable`. |

## TLS

This section is a specification for yawast2's TLS checks rather than a port
of yawast-ng's. yawast-ng's TLS checks date from about 2020 and relied on the
SSL Labs API (with SSLyze as a fallback). The SSL Labs integration is dropped
entirely, and every check below is implemented by yawast2 itself. The ng
column notes what yawast-ng covered, for reference only.

**Scope.** The checks judge a TLS server in general, not only as a browser
would see it. A configuration modern browsers refuse to use (SSLv3, export
suites, a 1024-bit RSA key) is still reported, because other clients (mail
servers, payment terminals, IoT devices, older libraries) may still
negotiate it. The design also allows TLS targets other than HTTPS (see
**Targets and transports**).

**Approach.**

- **Raw prober:** a ClientHello builder and parser enumerates what Go's
  `crypto/tls` cannot negotiate: SSLv2, SSLv3, export and legacy suites,
  arbitrary groups and signature algorithms. Enumeration only needs the
  ServerHello (and, for key exchange details, ServerKeyExchange), not a
  completed handshake.
- **`crypto/tls`:** for full TLS 1.2 and 1.3 handshakes, including reading
  the certificate chain, which TLS 1.3 encrypts.
- **`crypto/x509`:** for parsing and validating certificates.
- **Embedded datasets:** the Mozilla root store (with distrust dates) and
  any lists the checks need, refreshed weekly like the other data.
- **Results:** all inventory (protocols, suites, groups, certificates) is
  recorded as observations, and findings are reserved for problems.
- **Connections:** TLS checks connect directly, never through `--proxy`,
  because an intercepting proxy would terminate the TLS being tested.

Phase 1 (certificates) is implemented in `tls.certificate` and
`tls.revocation`, phase 2 (enumeration) in `tls.config`, phase 3 (protocol
features) in `tls.features`, and phase 4 (implementation vulnerabilities)
in one check per probe (`tls.heartbleed`, `tls.ccs-injection`,
`tls.ticketbleed`, `tls.robot`, `tls.padding-oracle`, `tls.alpaca`,
`tls.opossum`), all run by `yawast scan` on HTTPS targets. The vulnerable
behaviors are tested against a scriptable TLS 1.2 server in
`internal/tlsprobe`'s tests (no current library has them), and every probe
against Go's server and real sites for false positives. `tls.config` uses `internal/tlsprobe`, which
builds its own ClientHellos and reads only the server's first flight. TLS
1.3 probes send an empty key share, so the server names its suite and group
in a HelloRetryRequest, and no handshake is completed. A scan takes about
40 to 150 handshakes. For what needs a completed handshake (renegotiation,
resumption, tickets, early data, TLS 1.3 signatures), `internal/tlsprobe`
also completes handshakes itself: TLS 1.0 to 1.2 with AES (GCM or CBC) and
RSA, DHE, or ECDHE key exchange, and TLS 1.3 with AES-GCM and x25519 or
secp256r1. It does not verify the server's certificate or signatures. Some
servers (BoringSSL's) send TLS 1.3 tickets only with their first
application data, so `tls.features` sends a `HEAD /` request after the
handshake. The prober is tested against Go's `crypto/tls` server, OpenSSL's
`s_server` (when installed; CI has it), and a scriptable fake server for
what no current library serves. A certificate
counts as publicly trusted, so the CA/Browser Forum and CT rules apply, when
it chains to Mozilla's store, whatever `--trust-store` says.
`--exclude tls.revocation` keeps scans from contacting CAs for revocation.
AIA fetching (to complete an incomplete chain) only happens when a chain is
incomplete.

Severities below are a starting guide; each rule's catalog entry gives the
reasoning. Effort: **S** small, **M** medium, **L** large.

### Foundation

| Item | Status | Notes / effort |
|---|---|---|
| Raw ClientHello prober: SSLv2 (its own format), SSLv3, TLS 1.0–1.3; per-version enumeration of cipher suites, named groups, and signature algorithms; server preference order | ✅ | **L**. Everything under Protocols, Cipher suites, and Key exchange depends on it. Bounded by request budgets and `--rate`, since enumeration takes hundreds of handshakes. |
| Full handshakes with `crypto/tls` (certificate chain, ALPN, resumption, stapled OCSP, SCTs) | ✅ | **S**. HTTP application protocols are offered only to HTTPS targets: mail servers such as Exim refuse a handshake that offers protocols they do not speak, which stopped the certificate checks on those servers. |
| Direct connections, never through `--proxy` | ✅ | **S**. Decided: an intercepting proxy (Burp) terminates TLS, so through it the checks would measure the proxy, and no proxy setup avoids that. TLS checks connect directly, still under `--rate`, and the report notes this when a proxy is set (as the DNS checks do). The connection code lives in `httpx`, beside `Client.Dial`, so the lint rule against dialing in `checks/` still holds. |
| SNI behavior: the certificate served with and without SNI, and for an unknown name | ✅ | **S**. Observation; a missing default certificate or a mismatch is useful context. |
| Observations: protocols, suites per protocol (in server order), groups, signature algorithms, ALPN, extensions, the full certificate chain | ✅ | **S** once the prober exists. Recorded by `tls.certificate` (the connection and chain) and `tls.config` (protocols with their suites, groups, DH parameters, and the Mozilla profile). |
| Configuration summary against Mozilla's server-side TLS profiles (modern, intermediate, old, or none) | ✅ | **S**. Observation: a one-line answer to "how good is this config?", by a widely used standard. |

### Protocol versions

| Check | ng | Severity | Status | Notes / effort |
|---|---|---|---|---|
| SSLv2 enabled | ✓ | critical | ✅ | DROWN, and a broken protocol. |
| SSLv3 enabled | ✓ | high | ✅ | POODLE. Prohibited by RFC 7568. |
| TLS 1.0 or 1.1 enabled | TLS 1.0 only | medium | ✅ | Deprecated by RFC 8996 (2021). One finding per version. |
| Neither TLS 1.2 nor TLS 1.3 supported | | high | ✅ | |
| TLS 1.3 not supported | ✓ | low | ✅ | Best practice. Required by NIST SP 800-52r2 for US government servers since 2024. |
| Downgrade protection: TLS_FALLBACK_SCSV not honored (when older versions are enabled) | ✓ | low | ✅ | RFC 7507. Offers the second-newest version with the SCSV; tested when the server supports two or more versions from TLS 1.0 up. |
| Downgrade protection: TLS 1.3 server does not set the downgrade sentinel when it negotiates TLS 1.2 | | medium | ✅ | RFC 8446 §4.1.3. A missing sentinel defeats TLS 1.3's downgrade protection. |
| Version or extension intolerance: fails on an unknown higher version, GREASE values (RFC 8701), or a large ClientHello | | low | ✅ | Interoperability, and a sign of an outdated stack. Post-quantum key shares make ClientHellos larger than 512 bytes, which breaks some middleboxes. |

### Cipher suites

| Check | ng | Severity | Status | Notes / effort |
|---|---|---|---|---|
| NULL encryption or anonymous (aNULL: ADH, AECDH) suites | | critical | ✅ | No confidentiality, or no authentication. |
| Integrity-only TLS 1.3 suites (TLS_SHA256_SHA256, TLS_SHA384_SHA384; RFC 9150) | | high | ✅ | No encryption. Allowed only for specialized IoT use. |
| Export suites | ✓ | high | ✅ | FREAK and Logjam (export grade). |
| DES, RC2, or IDEA | ✓ (weak) | high | ✅ | |
| RC4 | ✓ | high | ✅ | Prohibited by RFC 7465. |
| 64-bit block ciphers (3DES) | ✓ | medium | ✅ | SWEET32. Reported because the suite is enabled. yawast-ng's volumetric test (many requests over one session) is dropped: slow, noisy, and not more conclusive. |
| No forward secrecy: static RSA, DH, or ECDH key exchange enabled | partial | medium | ✅ | One finding when any such suite is offered, with the suites. Also the precondition for ROBOT. |
| CBC suites enabled in TLS 1.2 | ✓ | low | ✅ | Lucky13 and the padding-oracle family. Many deployments keep them for compatibility, hence low. |
| No AEAD suite offered in TLS 1.2 | ✓ | medium | ✅ | |
| TLS 1.3 suites with truncated tags (TLS_AES_128_CCM_8_SHA256) | | low | ✅ | 64-bit authentication tag. |
| Server does not enforce its own suite order (TLS 1.2) | | info | ✅ | Lets clients pick weaker suites. Refined: reported only when a client listing a weaker suite (CBC, RC4, 3DES, no forward secrecy) before a forward-secret AEAD suite gets the weaker one. Following the client among equally strong suites is what BoringSSL and Go do, and what Mozilla's guidelines recommend. |

### Key exchange

| Check | ng | Severity | Status | Notes / effort |
|---|---|---|---|---|
| DHE parameters below 2048 bits (high below 1024) | ✓ | medium | ✅ | Logjam. |
| Well-known DH primes (RFC 2409, RFC 5114, and others) | ✓ | low | ✅ | Precomputation. RFC 7919 FFDHE groups are not flagged at 2048 bits and above. The RFC 2409/3526 MODP and RFC 7919 FFDHE primes are computed from their defining formulas (π and e), and tests check them against the RFCs. RFC 5114's primes are not formula-defined and are not included yet. |
| Ephemeral key reuse across handshakes (DHE or ECDHE) | ✓ | medium (DHE), low (ECDHE) | ✅ | DHE reuse in TLS 1.2 and earlier enables the Raccoon attack (CVE-2020-1968). |
| Weak or deprecated ECDHE groups: below 256 bits, binary curves, explicit curves | | medium | ✅ | |
| No post-quantum key exchange (hybrid ML-KEM, such as X25519MLKEM768) | | info | ✅ | "Harvest now, decrypt later". Default in major browsers since 2024–25. Decided: an info finding, not only an observation. |
| Weak signature algorithms for the handshake: MD5 or SHA-1, or RSA PKCS#1 v1.5 in TLS 1.3 | | medium | ✅ | SLOTH (CVE-2015-7575). PKCS#1 v1.5 signatures are not allowed in TLS 1.3 handshakes. TLS 1.2 is done, split into MD5 accepted (`tls.sigalg.md5`, medium) and SHA-1 accepted (`tls.sigalg.sha1`, low): many servers still sign with SHA-1 for clients that offer nothing else, as TLS 1.2 specifies. PKCS#1 v1.5 in TLS 1.3 (`tls.sigalg.tls13-pkcs1`) is done by `tls.features`, which completes a TLS 1.3 handshake offering only those schemes and reads the CertificateVerify. |

### Certificate and chain

| Check | ng | Severity | Status | Notes / effort |
|---|---|---|---|---|
| Expired, or not yet valid | ✓ | high | ✅ | |
| Expiring soon (within 14 or 30 days) | | low | ✅ | Thresholds may be configurable. |
| Host name not covered by the certificate | ✓ | high | ✅ | Subject alternative names only. A certificate with no SANs (CN only) is its own finding, since clients stopped using the CN around 2017. |
| Untrusted: self-signed, or no path to a trusted root | ✓ | high | ✅ | Decided: by default, the embedded Mozilla root store (from CCADB, refreshed weekly with distrust-after dates), so results are the same on every machine. `--trust-store system` uses the operating system's store instead, for private PKI. |
| Incomplete chain (intermediates missing; works only for clients that fetch them through AIA) | | medium | ✅ | Fails in many non-browser clients. |
| Chain problems: wrong order, unrelated extra certificates, the root included | | info | ✅ | |
| Distrusted CA: the chain ends at a root distrusted for certificates issued after a date (Symantec, Entrust, Chunghwa, Camerfirma, and so on) | Symantec only | high | ✅ | Uses the root store's distrust-after dates, so the list stays current without hand maintenance. |
| Weak key: RSA below 2048 bits, ECDSA below 256 bits, DSA | ✓ | high | ✅ | |
| CA key using ECDSA P-256, which Chrome stops trusting on March 15, 2027 | | medium | ✅ | `tls.cert.p256-ca`. Reported only when every chain to Mozilla's store (standing in for Chrome's) passes through a P-256 intermediate or root, so a cross-signed path that avoids P-256 is not reported. Skipped for STARTTLS services, which browsers do not use. Common today: Google Trust Services' WE1 and WE2 and Sectigo's E36 intermediates are P-256. |
| Known-vulnerable key: ROCA (CVE-2017-15361), Debian weak keys (CVE-2008-0166) | blacklist | high | ✅ | ROCA is a fast fingerprint test, with subgroups computed rather than copied. Debian weak keys (`tls.cert.debian-weak-key`) are checked against Debian's `openssl-blacklist` lists given with `--debian-weak-keys`; they're GPL-licensed, so yawast doesn't ship them. |
| Weak signature in the chain: MD2, MD5 (critical), SHA-1 (high); roots exempt | ✓ | critical / high | ✅ | |
| Validity period beyond the CA/Browser Forum maximum for its issue date: 398 days, 200 from March 2026, 100 from March 2027, 47 from March 2029 | | low | ✅ | For publicly trusted certificates. Private PKI is exempt. |
| No Certificate Transparency: fewer SCTs than Chrome and Apple require (embedded, stapled, or in the TLS extension) | | medium | ✅ | Publicly trusted certificates only. |
| Revoked (CRL or OCSP) | ✓ | critical | ✅ | CRLs as well as OCSP: Let's Encrypt ended OCSP in 2025. Decided: on by default, as clients do. It contacts the CA's CRL and OCSP servers, so a flag turns it off for offline or CI use. |
| No revocation information (no CRL distribution point and no OCSP URL) | | low | ✅ | Publicly trusted certificates only. |
| OCSP Must-Staple certificate but no stapled response | | high | ✅ | Clients that honor it fail to connect. |
| Wrong key usage or extended key usage (no serverAuth), or a leaf marked CA:TRUE | | medium | ✅ | |
| Precertificate served (the CT poison extension) | | high | ✅ | A mis-issued or misconfigured certificate. |
| Inventory: subject, SANs, issuer, validity, key, signature, serial, fingerprints, wildcard, and all certificates when several are served (RSA and ECDSA) | partial | — | ✅ | Observation. Both certificates are judged when a server has an RSA and an ECDSA one (the second read from a handshake offering only its key type), and each address's behind DNS round robin. |

### Protocol features

| Check | ng | Severity | Status | Notes / effort |
|---|---|---|---|---|
| TLS compression enabled | ✓ | high | ✅ | CRIME. |
| Secure renegotiation (RFC 5746) not supported | ✓ | medium | ✅ | |
| Client-initiated renegotiation allowed | | low | ✅ | Denial of service. Completes a TLS 1.0–1.2 handshake, then sends an encrypted ClientHello. OpenSSL has refused this by default since 3.0. |
| Extended Master Secret (RFC 7627) not supported (TLS 1.2) | | low | ✅ | Triple Handshake. Required by FIPS 140-3 TLS 1.2 profiles. Checked with TLS 1.2 only (the newest version the server has before TLS 1.3). |
| 0-RTT early data accepted (TLS 1.3) | ✓ | low | ✅ | Replay risk, if the application does not guard against it. Resumes with a ticket that allows early data, offering it (without sending any), and checks the server's EncryptedExtensions. |
| Session resumption: tickets and IDs supported, ticket lifetime | ✓ | — | ✅ | Observation. In the `tls.features` observation, with TLS 1.3 tickets and resumption. |
| OCSP stapling not supported | ✓ | info | ✅ | Only when the certificate names an OCSP responder (Let's Encrypt ended OCSP in 2025). Asked twice, two seconds apart, because servers such as nginx staple only after the first request. In `tls.certificate`. |
| Heartbeat extension enabled | ✓ | info | ✅ | Unneeded attack surface (see Heartbleed). |
| ALPN offered (h2, http/1.1, others); NPN still supported | | — / info | ✅ | ALPN is an observation. NPN is obsolete (info). h2, http/1.1, and http/1.0 offered one at a time (`tls.alpn` observation). BoringSSL still answers NPN, so most large sites get the info finding. |
| Encrypted Client Hello: an ECH configuration in the HTTPS DNS record | | — | ✅ | Observation, from `dns.records`. The HTTPS record is a `dns.record` observation, with `ech` and `alpn` in its data. |

### Implementation vulnerabilities

Each is a purpose-built probe that detects without exploiting. Like the
other active checks, each is declared with an intrusiveness level and
tested against xenon.

| Check | ng | Severity | Status | Notes / effort |
|---|---|---|---|---|
| Heartbleed (CVE-2014-0160) | ✓ | critical | ✅ | **M** `tls.heartbleed`. The heartbeat claims a length covering only the probe's own payload and padding: a vulnerable server echoes those bytes, a patched one discards the request, and no server memory is read. |
| OpenSSL CCS injection (CVE-2014-0224) | ✓ | high | ✅ | **M** `tls.ccs-injection`: two ChangeCipherSpec messages before the key exchange; a vulnerable server fails to decrypt the second (bad_record_mac or decryption_failed) instead of rejecting the first. |
| ROBOT: Bleichenbacher padding oracle in RSA key exchange | ✓ | high | ✅ | **M**. Tens of handshakes, comparing responses to malformed premaster secrets. Only when RSA key exchange is offered. `tls.robot`, after robot-detect: five premaster secret encodings (one correct), with and without ChangeCipherSpec and Finished; differences are confirmed with a second round, and the oracle classified as strong or weak. |
| Ticketbleed (CVE-2016-9244) | ✓ | high | ✅ | **S** `tls.ticketbleed`: resumes from a ticket with a 1-byte session ID. The 31 bytes a vulnerable server returns are discarded. |
| POODLE: SSLv3 with CBC, and POODLE-TLS (padding not checked, CVE-2014-8730) | ✓ | high | ✅ | **M** SSL 3.0 with CBC suites is `tls.poodle` (from `tls.config`); POODLE-TLS is `tls.cbc.poodle-tls` (from `tls.padding-oracle`): a valid MAC with bad padding bytes is accepted. |
| CBC padding oracles: GOLDENDOODLE, Zombie POODLE, Sleeping POODLE, OpenSSL CVE-2016-2107 and CVE-2019-1559 | SSL Labs only | high | ✅ | **L**. Malformed-record probes, comparing responses (the "padcheck" method). `tls.padding-oracle`: a valid control record, then bad MAC, bad padding, both, padding filling the record, and padding overflowing it, each on its own connection; differing reactions are confirmed with a second round. Needs a CBC suite the prober can complete (AES-CBC with RSA, DHE, or ECDHE). |
| DROWN | ✓ | critical | ✅ | SSLv2 on this server. The cross-server case (the same key on another host with SSLv2) needs other services scanned, and is out of scope for now. `tls.drown` (from `tls.config`). |
| ALPACA: cross-protocol attacks between TLS services sharing a certificate | | low | ✅ | **M**. Checks whether the server enforces ALPN and SNI strictly (rejects unknown ALPN values and names). `tls.alpaca`. Reported as info rather than low: most web servers accept unknown ALPN protocols and names (Microsoft, Amazon, and Apple among them), and the risk depends on other services sharing the certificate, which a web scan cannot see. |
| Opossum (2025): the HTTP port accepts an RFC 2817 `Upgrade: TLS` | | medium | ✅ | **S**. An HTTP-side probe of port 80. `tls.opossum`; xenon scenario `tls-upgrade`. |
| BEAST | ✓ | — | ➖ | Not a separate finding. Mitigated in clients, and covered by "TLS 1.0 enabled" with CBC suites. |

### Targets and transports

| Item | Status | Notes / effort |
|---|---|---|
| TLS on the HTTPS target (default) | ✅ | |
| TLS on any host and port (direct TLS: IMAPS, SMTPS, LDAPS, and others) | ✅ | `yawast tls host:port`. It runs the checks tagged `tls` (and, for SMTP, `mail`), except those testing the HTTP side (Opossum). The target is `tls://host:port`, and finding locations use that scheme. Probes that need the server to answer after a handshake send nothing, unless the protocol is known from `--starttls`. A server that speaks first (an IMAPS greeting) has its greeting discarded before probes read a reaction. |
| STARTTLS: SMTP, IMAP, POP3, FTP (AUTH TLS), LDAP, XMPP, PostgreSQL | ✅ | `--starttls smtp\|imap\|pop3\|ftp\|ldap\|xmpp\|xmpp-server\|postgres` (`internal/starttls`). Every connection the checks open performs the upgrade first, so all TLS checks apply. The SMTP client name is an address literal of the local address, which servers rejecting names that are not fully qualified accept. Checked against Gmail, Microsoft 365, Posteo, and Proton mail servers. Mail servers often limit new TLS sessions per minute (Postfix answers 454): that is recognized, and the report advises a lower `--rate` (`--rate 0.5` completed against Posteo). |
| Mail transport security: MTA-STS and TLS-RPT policies, and DANE TLSA records validated against the certificate | ✅ | Two checks. `mail.transport` covers the mail domain (the target's registrable domain, or `--mail-domain`). It runs in `yawast scan` when the domain has MX records, and in `yawast tls` for SMTP targets. It reports MTA-STS (the TXT record, and the policy fetched with the certificate validated against Mozilla's store and no redirects, as senders do; mode, mx coverage of every MX host, max_age), DNSSEC-signed DANE records on every MX host (port 25), and TLS-RPT. `tls.dane` validates the TLS service's own TLSA records (`_port._tcp.host`) against the served chain, and checks that they are signed. "Signed" means the resolver set AD or returned RRSIGs; yawast does not validate DNSSEC itself. |

## DNS and network

| yawast-ng check | yawast2 | Status | Notes / effort |
|---|---|---|---|
| `yawast dns <domain>` command (DNS checks only) | `yawast dns` | ✅ | Runs the DNS checks without scanning the website: addresses (reverse DNS, network owner), TXT, MX, NS, and HTTPS records, CAA, DNSSEC, and mail transport security (MTA-STS, TLS-RPT, DANE on the MX hosts). SRV and subdomain enumeration are opt-in (`--enable dns.srv,dns.subdomains`), as yawast-ng's `--srv` and `--subdomains` were. |
| CAA records missing (with CNAME chasing) | `dns.caa` | ✅ | Follows RFC 8659: climbs from the host name toward the TLD to the first name with CAA records, and the resolver follows CNAMEs. yawast-ng also climbed the CNAME target's parents, as an older erratum required. The records found are an observation. When no resolver answers, the check notes it instead of reporting CAA as missing. |
| DNSSEC not enabled | `dns.dnssec` | ✅ | DNSKEY at the registrable domain (public suffix list), with the keys (KSK/ZSK, algorithm) as an observation. |
| Informational: A/AAAA + PTR, TXT, MX, NS, SRV, IP owner (ASN) | `dns.records`, `dns.srv` (opt-in) | ✅ | Recorded as observations. Addresses get reverse DNS and their network owner. MX, NS and SRV targets get their address and owner, and null MX is recognized. Owners come from iptoasn.com data (public domain), embedded and refreshed weekly like the other datasets, so scans never download it. The weekly job rewrites the 11 MB upstream file into a 3 MB lookup format (no unrouted ranges, merged ranges, names stored once) that is exact for every IPv4 and IPv6 range. `--asn-data` takes another copy. The SRV list is yawast-ng's 775 names plus about 45 common services it lacked (SIP, XMPP, LDAP, Kerberos, autodiscover). |
| Subdomain enumeration (2,354 names, `--subdomains`) | `dns.subdomains` (opt-in) | ✅ | Same list. Better: wildcard domains are detected with random labels, and names that resolve only to the wildcard's addresses are ignored. |
| DNS zone transfer (AXFR) | `dns.zone-transfer` | ✅ | Not in yawast-ng. Asks each name server (one address each) for the registrable domain's zone; reports servers that send records beyond the SOA, with a count and example names. |
| Subdomain takeover: CNAMEs to deleted cloud resources or unregistered domains | `dns.takeover` | ✅ | Not in yawast-ng. The host name and the subdomains `dns.subdomains` found (which now keeps names whose CNAME does not resolve); 18 services from can-i-take-over-xyz (`checks/dns/takeover.yaml`), claimable when the service's name does not resolve or its "no such site" page is served (edge-case services at tentative confidence), plus CNAMEs into unregistered domains. Pages are requested only within the target's domain and host policy. |
| Open ports (`--ports`) | `network.ports` | ✅ | Opt-in and intrusive: TCP connections (through `--proxy`, 0.75s each, as yawast-ng) to yawast-ng's 999 common ports on each of the host's addresses; open ports are `network.port` observations with their usual service. |

## Mail

yawast-ng printed a domain's TXT and MX records; it did not evaluate them.
`yawast mail <domain>` checks a domain's mail security: the DNS policies here,
and (below) its MX hosts and client endpoints. The DNS checks here also run in
`yawast scan` (for the target's registrable domain) and `yawast dns`. All of them
read DNS only.

| Check | yawast2 | Status | Notes |
|---|---|---|---|
| *(not in yawast-ng)* `yawast mail <domain>` command | `yawast mail` | ✅ | A scan mode of its own, in the CLI and over MCP (`mode: mail`). The domain given is the one checked, not its registrable domain, so mail subdomains (`news.example.com`) can be checked; `yawast dns` does the same. |
| *(not in yawast-ng)* MX records | `mail.mx` | ✅ | MX hosts that are aliases (CNAME), IP addresses, unresolvable, in a domain that does not exist (anyone may be able to register it and receive the mail: high), or on private and reserved addresses; a null MX mixed with other records. Each MX host is recorded with its addresses and, for 30 hosted services (Google Workspace, Microsoft 365, Proofpoint, Mimecast, ...), the provider. |
| *(not in yawast-ng)* SPF | `mail.spf` | ✅ | Evaluated as receivers do (RFC 7208): includes and redirects are followed to count DNS-querying terms (over 10 is a permanent error, which real policies hit) and void lookups (over 2). Multiple records, invalid terms, includes of domains without SPF, and loops are permanent errors too, reported as one finding listing the problems. `+all`, including through an include, is high; `?all` or no `all` is low; `~all` is informational, since it is sound with an enforcing DMARC policy. The deprecated `ptr` is noted. Macros are counted but not expanded. |
| *(not in yawast-ng)* DMARC | `mail.dmarc` | ✅ | The policy that applies to the domain (its record, or its organizational domain's subdomain policy): missing, invalid (including a record with `v=DMARC1` out of place, or several records), `p=none` or `pct` below 100, `sp` weaker than `p`, no `rua`, and report addresses on other domains without the RFC 7489 section 7.1 authorization record, whose reports are never sent. |
| *(not in yawast-ng)* DKIM | `mail.dkim` | ✅ | Selectors cannot be listed, so 50 common ones are tried (Google, Microsoft 365, Fastmail, Proton, Zoho, sending services, and generic names), plus any given with `--dkim-selector`. Each key: RSA under 1024 bits (high), 1024 bits (low), SHA-1 only, testing mode (`t=y`), invalid; revoked keys are recorded. A domain answering every selector (a wildcard TXT record) is detected, and then only given selectors count. Not finding a key is never a finding. |
| *(not in yawast-ng)* Domains that send no mail | `mail.dmarc` | ✅ | A domain with no MX records whose SPF policy authorizes no one (or that has none) should publish `v=spf1 -all` and DMARC `p=reject`, or it can be spoofed, as is common with parked and web-only domains. Reported once, with what is missing (and a null MX recommended), instead of as missing SPF and DMARC. |
| *(not in yawast-ng)* MTA-STS, TLS-RPT, DANE (mail transport security) | `mail.transport` | ✅ | See the TLS section. |
| *(not in yawast-ng)* Every MX host scanned | `yawast mail` | ✅ | Each MX host, on port 25 with STARTTLS, gets the SMTP checks and the TLS checks (certificate, protocols, cipher suites, features, vulnerabilities, DANE), in one combined report whose check results name their host (schema 1.4.0). At most `--max-mx` hosts (10), each set of addresses once, and only allowed targets over MCP. Hosts run by a hosted provider get the SMTP checks only, unless `--mx-tls all`, since their TLS is the provider's (a provider's own domain is scanned in full). If port 25 is blocked on the scanning network, the report says so once. debian.org (3 self-hosted Exim MX hosts): about 160 seconds and 800 connections. |
| *(not in yawast-ng)* SMTP service | `mail.smtp` | ✅ | One connection per MX host: STARTTLS not offered (high) or failing (medium), authentication offered before STARTTLS (medium), VRFY and EXPN answered for `postmaster` (low). The greeting, EHLO extensions, recognized software (Postfix, Exim with version, Exchange, ...), and the negotiated TLS version and suite are recorded. Rate-limited greetings (421) are noted, not reported. Also runs in `yawast tls --starttls smtp`. |
| *(not in yawast-ng)* MX certificates judged by policy | `yawast mail` | ✅ | Senders validate MX certificates only under an MTA-STS policy in enforce mode. Without one, certificate validation findings on MX hosts (untrusted, expired, hostname mismatch, ...) are informational; with one, they keep their severity, since enforcing senders will not deliver. Each says which applies (`severity_context`). |
| *(not in yawast-ng)* Mail client endpoints (submission, IMAP, POP3) | `mail.clients` | ✅ | Found from SRV records (RFC 6186 and 8314; a `.` target means not offered), the Thunderbird autoconfiguration file (`autoconfig.<domain>`, or `.well-known` on the domain), or, when neither exists, the usual names (`mail`, `imap`, `smtp`, `pop`) on the standard ports. Each endpoint is checked as a client would: no TLS (high), login offered before STARTTLS (IMAP without LOGINDISABLED, POP3 USER or SASL, SMTP AUTH: medium), a failing handshake, and a certificate that is untrusted, expired, or does not name the host (medium, since clients validate). Autoconfiguration that tells clients to use no TLS is reported. Endpoints run by hosted providers are recorded but not checked, and over MCP only allowed targets are contacted. Only in `yawast mail`. |
| *(not in yawast-ng)* BIMI | `mail.bimi` | ✅ | The `default._bimi` record is recorded (logo and Verified Mark Certificate URLs). Reported when malformed or not HTTPS, and, for information, when DMARC does not enforce, since clients then ignore it. |
| *(not in yawast-ng)* Open relay | `mail.open-relay` (opt-in, intrusive) | ✅ | Offers mail from a reserved example domain (and from the domain's postmaster) to a recipient on another reserved domain, and stops when the recipient is accepted or refused: no message is ever sent (no `DATA`), and the transaction is reset. A server that accepts recipients and rejects messages later would also be reported, hence firm confidence. |

## Scanner capabilities

Not checks, but features yawast-ng has that affect what can be detected.

| yawast-ng capability | yawast2 | Status | Notes |
|---|---|---|---|
| Following the target's redirects (HTTP to HTTPS, www and the bare domain), and HTTPS when HTTP does not answer | engine (`ResolveTarget`) | ✅ | Before the scan, yawast follows the target's redirects while each hop stays on the same registrable domain and changes the scheme or host, then scans the final URL. yawast-ng did the same (its `check_ssl_redirect` and `check_www_redirect`). Without this, `http://` targets that redirect to HTTPS were scanned as a single redirect response. Redirects that only change the path (to a login page, a language prefix) are not followed. A redirect to another site is not followed, and is recorded. An `http://` target that refuses connections on the default port falls back to `https://`. The `target.redirect` observation records the URL given, the hops, and any fallback or offsite redirect. `yawast tls` targets are used as given. |
| Crawling / spidering | `discovery.crawl` | ✅ | `--max-pages`, default 1,000. yawast-ng's limit is `max_spider_pages` in `~/.yawast-ng.json`, default 10,000. yawast2's default is lower because every distinct parameter found is tested by the injection checks. Breadth-first to depth 5, 8 fetches at a time, with results independent of response timing. Same-origin and, for a target with a path, under its directory (as yawast-ng's `startswith(base_url)`); collects forms and parameters, and avoids links that look destructive (yawast-ng's `is_unsafe_link`, now the shared safety filter, `inject.Hazard`: deleting, signing out, unsubscribing, judged by path, link text, and confirmation prompts). Forms and API requests that look destructive aren't tested (yawast-ng's `is_unsafe_form`, extended to API operations, method overrides, and action parameters; `--destructive` lifts it, except for sign-outs). Unlike yawast-ng, a form with a password field is tested unless it changes or resets a password, so login forms stay covered. Seeded from robots.txt and sitemaps. At most 10 query-string variants of one path are fetched (calendars, paging), though every variant's parameters are tested. When the budget is reached, the report says so (`checks[].notes`). |
| *(not in yawast-ng)* Client-rendered (JavaScript) applications | `discovery.render` | ✅ | New in yawast2. Pages whose HTML is an application shell (scripts plus an empty framework mount element or a `<noscript>` asking for JavaScript, with almost no text, links, or forms) are loaded in headless Chrome. Detection checked against real sites: Excalidraw, Netlify, Proton Mail, Discord, and diagrams.net are shells; server-rendered React, Vue, and Angular sites (react.dev, vuejs.org, angular.dev), GitHub, Reddit, and Wikipedia are not. The rendered DOM's links (client-side routes), forms, and parameters are added to what the HTML crawl found, so the active checks test them. For example, user enumeration finds login forms that exist only after rendering. Up to 50 pages, to depth 3, following routes but not re-rendering server-rendered pages. Same-site XHR and fetch requests are recorded (`api.requests`, query values omitted); third-party analytics are ignored, and do not hold up the wait for a page to settle. `--render auto` (default) renders when needed and a browser is found, `always` renders every crawled page, `never` skips. The browser is shared by every check that needs one, uses `--proxy`, headers, cookie, and User-Agent, and counts page loads against `--rate`. Without a browser, the report notes which checks had little to test. The captured requests to the target's origin become injection points: query parameters (tested at the default level), and the fields of JSON bodies (addressed by path, such as `filter.limit`) and form bodies (non-idempotent, so tested at `--level intrusive`, like POST forms). Each payload is sent with the request's own `Accept`, `Authorization`, and `X-` headers, which APIs serving only their own front end often require. Requests to other hosts of the site (`api.example.com`) are listed in a note, to be scanned as targets of their own. xenon scenarios `spa-user-enum`, `spa-sqli-api-query`, and `spa-sqli-api-json`. Credential screens without an HTML form are submitted once to capture their request, for user enumeration (and the request is an injection point too). |
| *(infrastructure only in yawast-ng)* Choosing checks by the identified technology stack | `internal/stack`, `recon.stack`, `--stack`, `--assume` | ✅ | yawast-ng collected technology data but never used it to choose checks. yawast2 builds a stack profile (CDN or proxy in front, server, OS, language, framework, database) from what the scan has already collected: `Server`, `X-Powered-By`, `X-AspNet-Version` and similar headers; session cookie names (`PHPSESSID`, `ASP.NET_SessionId`, `JSESSIONID`, ...); generator tags, `__VIEWSTATE`, `wp-content` and Rails CSRF markers; the extensions of pages the site served; and the databases and languages in error messages. Behind a detected CDN, the `Server` header is not trusted to name the origin. The profile is used conservatively: nothing is excluded for lack of evidence, and a technology is ruled out only when a conflicting one is identified with certainty and nothing collected shows the excluded one. So a site that mixes ASP.NET and a PHP blog keeps both. What it saves: the file wordlist drops names for excluded languages (on an identified ASP.NET site, the 4,533 `.php` and 410 `.cfm` guesses, among others); `files.yaml` entries carry a `tech:` requirement (phpinfo pages, Apache and nginx status pages, ASP.NET trace and ELMAH, Tomcat consoles, Struts samples, Jira); command injection sends only the identified OS's shell payloads; checks declare `Meta.Requires`, and a check whose requirement is ruled out is reported as skipped, "not applicable", with the reason (the Tomcat, ASP.NET, Telerik, PHP-FPM, Rails, and WordPress checks); and SQL injection tries the identified database's time-based payloads first (ordered, never dropped). Each check notes what it skipped and why. Discovered items (crawled pages, linked files) are always tested; only guesses are filtered. `--stack off` disables filtering; `--assume php,linux` declares what the scan cannot see (behind a CDN, for example). A check named exactly in `--checks` or `--enable` always runs. The `stack` observation records the profile and its evidence. Checked against real sites (wordpress.org, php.net, drupal.org, nodejs.org, and others behind CDNs, where the origin is correctly left unidentified). xenon mixes every stack on one origin, so nothing is excluded there, which the integration test confirms costs no findings. |
| *(not in yawast-ng)* Testing one request without a crawl | `discovery.target`, `--data`, `--method`, `--content-type`, `--param` | ✅ | New in yawast2. The target URL's query parameters, and a form-urlencoded or JSON body given with `--data`, become injection points. They are tested first, with the values given, and `--param` restricts every injection check to the named parameters (JSON fields by path). With `--checks inject.sqli`, only that check runs: about 4 requests to confirm xenon's `/product?id=`. Body fields are non-idempotent, so they are tested at `--level intrusive`. Before this, selecting an injection check alone tested nothing, because points came only from the crawl. |
| *(not in yawast-ng)* AI agent interface | `yawast mcp` | ✅ | New in yawast2. An MCP server (stdio) whose tools list checks, rules, and options, run scans (targeted or full, web, TLS, or DNS), and page through results and evidence. The tools are generated from the check registry, the rule catalog, and the option table that the command line also uses, so new checks and options reach agents unchanged. The person running the server sets the limits: `--allow-target` (optional), `--max-level`, `--max-scans`, and the options that read files or URLs, choose executables, set the proxy, or set the request rate, which agents cannot change. Signing in is not offered to agents. |
| Proxy (`--proxy`, e.g. Burp) | `--proxy` | ✅ | http, https, and socks5 proxies, with credentials in the URL. All scan traffic uses it, including hand-built requests (tunneled with CONNECT or SOCKS5 so they are not rewritten); a lint rule stops checks from opening their own connections. |
| Session cookie / headers | `--cookie`, `--header` | ✅ | Credentials given this way (`--cookie` values, and headers named like credentials) are redacted from evidence. |
| *(not in yawast-ng)* API descriptions from files | `--openapi`, `--graphql-schema`, `--graphql-url` | ✅ | New in yawast2. OpenAPI documents are rebased onto the target (servers keep their path); GraphQL schemas in SDL or introspection JSON. |
| *(not in yawast-ng)* CI triage: config file, ignore rules, baselines | `--config`, `--ignore-file`, `--baseline` | ✅ | New in yawast2. Findings are marked (not dropped) as suppressed or new/unchanged when recorded, so JSONL, SARIF, and `--fail-on` agree. |
| *(not in yawast-ng)* App profile | `--profile app` | ✅ | New in yawast2. Leaves out checks tagged `tls`, `dns`, `mail`, or `deployment`, and findings whose rule is tagged `deployment` (HSTS, server banners, the default error page's version, Secure cookies over HTTP), unless a check is named exactly. Loopback targets get no rate limit (profile or not; an MCP client can set the profile but not the rate). |
| *(not in yawast-ng)* URL scope | `--include-url`, `--exclude-url` | ✅ | New in yawast2. Path prefixes or `re:` expressions, enforced in the HTTP client for the crawler and every check; refused requests counted in `stats.out_of_scope_requests`. |
| JSON output | `json`, `jsonl`, `sarif`, `markdown`, `junit`, `text` (`yawast report` converts a saved report) | ✅ | Better: versioned schema, stable rule IDs, fingerprints, SARIF, exit codes. |
| Authenticated scanning by logging in (`--user`/`--password`, login form detection) | `auth.login` | ✅ | `--login-user`, `--login-password` (or `YAWAST_LOGIN_PASSWORD`, kept out of shell history), and optionally `--login-url`; otherwise the target page and the usual sign-in paths are tried. The sign-in runs in the headless browser in the recon phase, so HTML forms and script-driven sign-ins (fetch, bearer tokens in storage) both work. Success means the password input is gone and the server did not refuse (401/403). The session (the browser's cookies for the target, and the `Authorization` header the app's own requests carry) is sent with every later request, merged with any cookie a probe sets, and shared by the browser's tabs. Its secrets and the password are redacted from evidence. The crawl re-reads the target page signed in, and avoids logout links. A failed sign-in leaves the scan unauthenticated, with a note. Not handled: multi-step sign-ins (username, then password on a second page), CAPTCHAs, MFA, and sessions that expire mid-scan. xenon scenario `members-sqli` (`TestXenonAuthenticated`). |
| *(not in yawast-ng)* Lost sessions: detect, sign in again, retry | `httpx.SessionGuard`, `auth.login` | ✅ | New in yawast2. Suspicion from a cleared session cookie, `--logged-out-match`, or a redirect to the sign-in page or a 401 for a method and path that answered 2xx earlier; confirmed with `--login-check-url` (and `--logged-in-match`) when given; one sign-in at a time, then the request is retried (not one that ended the session). At most 10 sign-ins; a session that can't be restored marks the report incomplete. xenon scenario `session-expiry`. |
| Informational data in reports (methods, HSTS preload, DNS records, technologies) | report `observations` (schema 1.3.0) | ✅ | Observations hold facts that are not problems. They are kept apart from findings, so they never affect `--fail-on`, SARIF, or fingerprints. Kinds so far: `technology` (every detected product and version, with its current/outdated/unsupported status, plus JavaScript libraries, WAFs and CDNs, Rails, and Telerik), `http.methods`, `hsts` (the site's policy; yawast-ng's HSTS preload-list lookup sent the domain to a third-party service and is not done), `third-party.scripts`, `crawl` (coverage), `injection.points`, `robots.txt`, and `sitemap`. Checks declare the kinds they record, as with rules. They appear in JSON, as JSONL events, and as a text summary. DNS records will use the same mechanism. |
| Plugin system (Python entry points) | none | ❌ | Replaced by design with declarative YAML checks plus compiled checks. Generalizing `files.yaml` into request/match definitions would cover most plugin use cases. **M** |

## Suggested order

1. ~~**Quick wins (mostly S):** disclosure headers, security headers, cookie
   variants, HTTP methods, content checks (insecure links, internal IPs, SRI),
   and known-path YAML entries.~~ Done.
2. ~~**Observations in the report schema**, before checks that are mainly
   informational (DNS, technologies, WAF, sitemap).~~ Done (schema 1.3.0).
3. ~~**Product identification and the version data pipeline**~~ Done,
   including vulnerable JavaScript libraries (Retire.js).
4. **TLS**, in phases:
   1. ~~Full handshakes with `crypto/tls`, certificate and chain checks, and
      the embedded Mozilla root store.~~ Done.
   2. ~~The raw ClientHello prober, with protocol, cipher suite, key exchange,
      and signature algorithm enumeration, plus observations and the Mozilla
      profile summary.~~ Done.
   3. ~~Protocol features (renegotiation, compression, EMS, fallback SCSV,
      0-RTT, stapling).~~ Done, including TLS 1.3 handshake signatures.
   4. ~~Implementation vulnerability probes, simplest first: Heartbleed, CCS
      injection, Ticketbleed, then ROBOT and the padding oracles.~~ Done.
   5. ~~Targets beyond HTTPS: direct TLS on any port, STARTTLS, and mail
      transport security.~~ Done.
5. **Application-specific checks** (Tomcat, ASP.NET, WordPress, Jira, Rails,
   PHP) and wordlist discovery.
6. ~~**Open redirect, DOM XSS, and authenticated scanning.**~~ Done.

As each area lands, add matching xenon scenarios (and safe twins) so the
integration suite proves detection, and update this file.
