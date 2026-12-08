---
layout: doc
title: Changelog
permalink: /changelog/
description: What changed in each version of yawast.
---

<!-- Generated from CHANGELOG.md by scripts/update-site-data.sh; edit that instead. -->

## 0.16.0 - In Development

* The browser checks run in parallel where their work doesn't depend on itself:
  * `auth.password-policy` tests up to three forms at once.
  * Its in-page tries run on three tabs, the independent ones together, with lengths searched three a round.
  * The server stage runs alongside, in a browser context of its own (so the in-page tabs can't replace the session its form's CSRF token belongs to), and waits for the server's answer however long it takes.
  * `privacy.leaks` visits four pages at once, and `inject.dom.browser` tests four pages at once.
  * A full scan of xenon is back to what it took before `auth.password-policy`, and the browser DOM check's tests run in a third of the time.
* `auth.password-policy` waits out a server's rate limit (allauth allows 20 registrations a minute) rather than reading its refusal as the password's. A minimum length is reported from the page alone only when the page refused a shorter password itself: a page that checks nothing says nothing about the server.
* The `http.methods` observation's value says what it records, `advertised` (OPTIONS) or `accepted` (`http.methods.probe`): with the same empty value, whichever check ran second had its observation dropped as a repeat.
* New `auth.password-policy` (headless browser): password rules NIST SP 800-63B-4 forbids or advises against, on registration and password change forms (crawled, at the usual paths, and behind sign-in pages' registration links):
  * Passwords are tried by filling the form and submitting it, each typed key by key (so a `maxlength` cuts it). The tries: 20 characters of every type (a length the form takes, twice, or the form can't be judged); the shortest and longest lengths taken, 4 to 64; then, at a length between them, lowercase letters alone and with each other type, digits alone, a space, and a non-ASCII letter.
  * In the page, every request but GETs is held, so nothing is sent: a password the page submits is one it takes. Registrations are also sent to the server at `--level intrusive`, with an email address that isn't one (and an account name that exists, when known), so no account is made: a password is refused when the page that comes back has a new message about it. If a strong password's page has no form, the check stops, as an account may have been made. Password changes are tested only in the page, as sending one could change the account's password.
  * New rules: `auth.password-policy.composition` (character types required, or all-digit passwords refused), `.min-length` (under 8), `.min-length-single-factor` (8 to 14, for passwords that are the only factor), `.max-length` (under 64, or a field that cuts passwords short), `.characters` (spaces or Unicode refused), `.password-managers` (paste blocked), and `.kba` (security questions, password hints). Each quotes NIST, says whether the page, the server, or both enforced it, and gives the message shown.
  * Validated in a new lab (`test/labs/password-policy`): Gitea (default and with complexity rules), Keycloak (no policy, and strict), Django with allauth, Rails with Devise, Joomla, and Moodle. All of them enforce their rules on the server, every rule was found, and no account was made (the lab lists them afterwards). xenon v0.59.0 adds `password-policy-page`, `password-policy-change`, and `password-policy-server`.
* New `privacy.leaks` (headless browser): sensitive data a site's pages send to third parties, such as analytics, session replay, error reporting, and ad pixels, found by watching for values yawast knows:
  * Up to 20 pages are loaded with every request captured: XHR, fetch, beacons, image pixels, navigations, and WebSocket messages, bodies included. Pages with tokens in their URLs, tracking code, or sensitive fields come first.
  * Made-up values are typed into fields by their meaning, with real key events: an email address, phone number, name, postal address, date of birth, username, government ID (`900-00-…`, never a real SSN), payment card (a Luhn-valid test number), bank account, health information, or a password. One test error is raised where an error reporting library is loaded, and the page is then left, so libraries send what they hold.
  * Requests to other sites, and to known vendors' collection endpoints on any host (a vendor proxied through the site), are decoded (URL encoding, query strings, JSON, base64, gzip and zlib streams anywhere in a body, deflate, lz-string) and searched for those values (as written, escaped, and SHA-256 hashed), and for the scan's own secrets: the account's password and session, tokens in the page's URL, and tokens in the browser's storage.
  * Requests carrying the scan's own secrets are answered in the browser and never leave.
  * New rules: `privacy.leak.credential` (critical), `privacy.leak.secret` and `privacy.leak.sensitive` (high), and `privacy.leak.pii` (low). Each finding names the vendor (about 50 known), the field, and the decodings that found the value. Hashed identifiers (ad pixels' matching) are `privacy.hashed-identifier` observations, and `privacy.destinations` lists every third party the pages sent to.
  * The page doesn't see an automated browser (`navigator.webdriver` false, Chrome's client hints; the user agent is unchanged), as analytics libraries such as PostHog stop sending for automated browsers.
  * Validated in a new lab (`test/labs/privacy`): real PostHog, Sentry, Segment, Mixpanel, Datadog RUM, rrweb, and GA4 libraries, misconfigured as often seen and configured to keep data private, sending to a local sink that stands in for the vendors. xenon v0.58.0 adds `privacy-replay-inputs`, `privacy-token-analytics`, `privacy-sensitive-events`, and `privacy-hashed-email`.
* New `inject.ldap`: LDAP injection, reported only when the input is shown to be read as LDAP filter syntax, each way something no other backend does:
  * a filter error: `)(` appended gives an LDAP library's filter error (PHP, JNDI, ldap3, go-ldap, System.DirectoryServices, Net::LDAP, Active Directory), where letters appended don't;
  * a condition: from a value that finds an entry, `)(objectClass=*` (true for any entry) and `)(!(objectClass=*)` (false) answer as the value and as no match, or the other way about in an OR, twice;
  * an escape and a wildcard: the value with its first letter as an RFC 4515 escape (`\61lice`) finds what it does, with another letter's escape nothing, and with its last letter as `*` what it does.
  * The value that finds an entry is the parameter's own, a configured username (`--username`, `--login-user`) in a field named like one, or, when neither does, a letter followed by `*` where `*` alone finds something: so a sign-in form that says whether it found the account is tested with no account known.
* New `auth.ldap-login` (signed in): sign-ins that search for the name and bind as the entry found answer every failure alike, so nothing shows from outside. Given an account (`--login-user`), it signs in again, each time in a fresh session, as the name without its last letter (must fail), with that letter as `*` (must succeed, twice), and with its first letter as an RFC 4515 escape (certain; the sign-in request is replayed with it when the form refuses a backslash, as email inputs do).
* Validated in a new lab (`test/labs/ldap`): PHP, Flask and ldap3, JNDI, ldapjs, go-ldap, and System.DirectoryServices.Protocols against OpenLDAP (searches, lookups, and sign-ins; errors shown and hidden; AND, OR, and bare filters), each with an escaping twin; Moonraker 0.9.3 (CVE-2026-24130) and 0.10.0, found knowing no account; and Thunderdome 1.16.2 (CVE-2021-41232) and 1.16.3, found signed in. xenon v0.57.0 adds `ldap-search-error`, `ldap-profile-blind`, and `ldap-login-oracle`.
* New `inject.deserialization`: insecure deserialization, in any cookie the site sets (whatever its name or length), cookies given with `--cookie`, parameters, and JSON and XML request bodies (at intrusive). Values are decoded (URL encoding, base64, hex, gzip) and recognized as Java serialization, .NET BinaryFormatter, Python pickle, PHP serialize, Ruby Marshal, Json.NET with `$type`, fastjson and Jackson JSON with types, tagged YAML, or XStream and XMLDecoder XML. Two rules:
  * New `inject.deserialization.input`: a serialized object in client input, where nothing more could be shown.
  * New `inject.deserialization` (critical): the server is shown to deserialize what a client sends, harmlessly: a string the page shows, changed to a random one as long (so the object stays valid), is shown; pickle runs `getattr(str, "upper")(marker)`, and node-serialize a function returning a sum; a type renamed at random is named in the error (certain), or fails where the same change to a value doesn't (firm); plain JSON gets random Jackson, Json.NET, and fastjson types (named in the error), and fastjson a harmless class (`java.util.zip.CRC32`) created with autoType on, or one autoType refuses created after `java.lang.Class` caches it (the 1.2.25-1.2.47 bypass); Apache Shiro's rememberMe accepts an empty principal collection encrypted with one of 40 published keys (CVE-2016-4437, at the site's root and each directory); and at intrusive, a pickled `time.sleep` delays the response as asked, twice. Where a confirmation didn't come from a type, a renamed type named in the error is added as evidence of a class lookup.
  * Validated in a new lab (`test/labs/deserialization`): pickle, PHP, Java, Ruby, node-serialize, BinaryFormatter, and Json.NET apps with safe twins, and open-source applications as vulhub packages them: its pickle app (shown and blind), fastjson 1.2.24 and 1.2.45, Jackson 2.8.8, Shiro 1.2.4, and XStream 1.4.15. xenon v0.56.0 adds `deser-java-cookie`, `deser-php-cookie`, `deser-pickle-cookie`, `deser-jackson-api`, and `shiro-rememberme-default-key`.
* New `http.viewstate` (passive): state in pages' forms that a client could forge, which the server deserializes (a gadget runs code):
  * New `http.viewstate.no-mac`: an ASP.NET `__VIEWSTATE` without a MAC (EnableViewStateMac off). It is parsed as Microsoft's ObjectStateFormatter writes it, so nothing after the state is certain, and a MAC (20 to 64 bytes) isn't reported; Mono's layout (zero padding, the MAC after it) is recognized too.
  * New `http.viewstate.jsf-unencrypted`: JSF client-side state that decodes, after gunzip, to a plain Java serialized object: MyFaces with `USE_ENCRYPTION` off, or Mojarra before 2.2 (unencrypted by default).
  * Validated in a new lab (`test/labs/viewstate`): WebForms under Mono with and without a MAC and encrypted, MyFaces 2.2 and Mojarra 2.1 and 2.2 with client-side state encrypted and not, and server-side state. xenon v0.55.0 adds `viewstate-no-mac` and `jsf-viewstate-unencrypted`.
* New `apps.apache.proxy-ssrf` (`app.apache.cve-2021-40438`): Apache httpd 2.4.48 and earlier mod_proxy SSRF, exploited in the wild. On the target and paths under other first segments, `?unix:` with a 4,096-character socket path, `|`, and another page of the site itself: a vulnerable proxy answers with that page (a same-length `unyx:` control doesn't). The published proofs of concept name a third party, and Apache keeps that connection in its pool: in the lab, visitors then got the third party's 403s instead of the site, and a short socket path gives them 502s. Naming the site itself leaves every visitor's page correct, which the lab checks after each scan. It needs the server to reach its own public name. Validated in a new lab (`test/labs/apache-proxy`); xenon v0.54.0 adds `apache-proxy-ssrf`.
* New `http.alias-traversal`: nginx's "off-by-slash" (`location /static { alias /app/static/; }`), where `/static../` reaches the directory above the alias, often the application's source and configuration. For each directory prefix of the site's files, a file the site serves is requested with "." after the prefix (`/static./css/app.css`, served only through such an alias), then through "../" and the alias directory's name (certain when read back; firm when the name isn't guessed); a random directory in its place must not serve it. Only the site's own files are requested. Validated in a new lab (`test/labs/nginx-alias`); xenon v0.53.0 adds `nginx-alias-traversal`.
* New `apps.apache.traversal` (`app.apache.cve-2021-41773`): Apache httpd 2.4.49 and 2.4.50 path traversal (CVE-2021-41773, CVE-2021-42013), both exploited in the wild. From the stock aliases, ".." encoded as each release fails to catch: a POST to `/bin/sh` whose body only echoes the sum of two random numbers shows code execution (mod_cgi), and otherwise a GET of `/etc/passwd` shows the file read. Validated on 2.4.49, 2.4.50, and 2.4.51, with and without mod_cgi and as shipped, in a new lab (`test/labs/apache-traversal`); xenon v0.52.0 adds `apache-cgi-traversal`.
* New `http.put` (intrusive, on by default): directories anyone can write files to with PUT (WebDAV shares, nginx `dav_methods`, Apache `mod_dav`, Tomcat's `readonly=false`), from the opt-in `http.methods.probe`, which tried only the target's directory. A text file with a random name and a random string is PUT in the target's directory, the root, and crawled directories (up to 20, those named like uploads first), requested, and deleted; only a file served back counts, so servers that answer 201 or echo the body aren't reported. Each writable directory is reported at its own URL, once. Validated in a new lab (`test/labs/put`); xenon v0.51.0 adds `put-writable`.
* Path traversal (`inject.path-traversal`) also reads `/WEB-INF/web.xml` on Java sites: from the application's root and one to four directories below it, as a servlet's own file lookups (`getResourceAsStream`, `getRealPath`) can't leave the application but reach `WEB-INF`, which `/etc/passwd` and `win.ini` missed. Query strings carry the slashes as written, so a Tomcat RewriteValve vulnerable to CVE-2025-55752 is reported once, by `apps.tomcat.rewrite`. Validated on Tomcat in `test/labs/tomcat-rewrite`; xenon v0.50.0 adds `java-webinf-traversal`.
* New `apps.tomcat.rewrite` (`app.tomcat.cve-2025-55752`): Tomcat's RewriteValve path traversal (CVE-2025-55752; 9.0.0.M11-9.0.108, 10.1.0-M1-10.1.44, 11.0.0-M1-11.0.10, and 8.5.6 onwards), where a rule copying a query parameter into the path normalized it before decoding it, so `%2e%2e/` reached `/WEB-INF/`. On Java sites, each GET query parameter is sent `%2e%2e/` (one to four times) then `WEB-INF/web.xml;`, which must return the deployment descriptor while plain `../` doesn't: only a read, of the file the flaw exposes. Validated on 9.0.108, 10.1.44, and 11.0.10 with three rule shapes and their fixes, a rule allowing only safe characters, and an application's own traversal, in a new lab (`test/labs/tomcat-rewrite`); xenon v0.49.0 adds `tomcat-rewrite-traversal`. CVE-2025-55754 (escape sequences in Tomcat's console log, published with it) isn't tested: it only shows on the server's console.
* New `apps.tomcat.partial-put` (`app.tomcat.cve-2025-24813`, intrusive): Tomcat's partial PUT session deserialization (CVE-2025-24813; 9.0.0.M1-9.0.98, 10.1.0-M1-10.1.34, 11.0.0-M1-11.0.2), exploited in the wild for code execution. For each application with a page that starts a session, a partial PUT writes an inert session (only times, flags, and its ID, no attributes: nothing that can run) where a FileStore looks for sessions, and the page, requested with that session's ID, starts no new session, while IDs with no file do. No gadget is sent and no callback is needed. The session expires a minute later. Validated on 9.0.98, 10.1.34, and 11.0.2 and their fixes, and with writes off, partial PUT off, and sessions in memory, in `test/labs/tomcat`; xenon v0.48.0 adds `tomcat-partial-put`.
* `http.graphql` checks each GraphQL endpoint's configuration, validated on Apollo Server 5, GraphQL Yoga 5, express-graphql, graphene-django, and Strawberry in a new lab (`test/labs/graphql`):
  * New `http.graphql.suggestions`: introspection is off, but errors for misspelled fields name the real ones ("Did you mean"), which rebuilds the schema a guess at a time. Apollo Server 5 in production does this unless `hideSchemaDetailsFromClientErrors` is set.
  * New `http.graphql.ide`: GraphiQL, GraphQL Playground, Apollo Sandbox or Explorer, Altair, or Voyager served, at the endpoint or the usual paths.
  * New `http.graphql.batching`: an array of operations run as one request, which gets past rate limits counted per request. Aliases do the same in one operation, but every server tested allows them, so 100 aliases answered are recorded with the endpoint instead.
  * New `http.graphql.csrf`: a mutation run from a request a page can send cross-site without a preflight (a form post, multipart, text/plain, or GET). The probe is `mutation { __typename }`, which runs no resolver. GraphQL Yoga 5's defaults, express-graphql, and graphene-django under `csrf_exempt` accept form posts; Apollo Server's CSRF prevention, Yoga's CSRF plugin, Django's middleware, and Strawberry don't.
  * Endpoints that only batch (graphene-django's batch view, and `/graphql/batch`) are found.
  * xenon v0.47.0 adds `graphql-suggestions`, `graphql-ide`, `graphql-batching`, and `graphql-csrf`.
* `http.directory-listing` requests up to 100 unfetched directories of crawled pages (was 50).
* New `inject.redos` (intrusive): regular expression denial of service. Runs of letters, digits, or backslashes after a quote, ended by a character the pattern can't match (`aaaa…!`), a little longer each time, in every parameter; a quoted option of backslashes in a form's `Content-Type` (python-multipart before 0.0.7 under FastAPI and Starlette, CVE-2024-24762); and long runs of spaces in `If-None-Match` (Rails before 7.0.4.1 on Ruby before 3.2, CVE-2023-22795; Express before 4.15.5, CVE-2017-16119). Reported when the response time grows exponentially with the length (or, for the header, at least as its square) over three or more lengths, a same-length control stays fast, and the slowest input is slow again. The input stops growing once a response is a few hundred milliseconds slower than the control, so no response should take much more than a second. It runs in a new phase, `load`, after the other active checks, so its slow responses can't disturb their timing.
* A ReDoS lab (`test/labs/redos`): the same backtracking pattern on Node, Python, Ruby 3.1 (found) and on Ruby 3.2, Java 21, PHP, and Go (not: they memoize, cap backtracking, or don't backtrack); email, name, phone, and quoted-text patterns on Express with linear twins; and the three CVEs, with fixed versions. xenon v0.46.0 adds `redos-username` and `redos-if-none-match`.
* CORS (`http.cors`) tries more origins than a random one and `null`. Allowed with credentials, each is reported:
  * Three look-alikes any attacker can register, reported as `http.cors.origin-reflected`: the site's name followed by another domain (an allow-list checked with `startsWith`), another domain ending in the site's (`endsWith`), and a subdomain's name followed by another domain (a subdomain pattern without `$`, which is every Flask-CORS pattern without one, as it matches with `re.match`).
  * New `http.cors.subdomain-trusted`: any subdomain of the site's domain.
  * New `http.cors.http-origin-trusted`: an HTTPS site that trusts itself over `http://`.
* New `http.urls`, which finds secrets in the URLs the site gives (its links, redirects, form actions, and its scripts' requests):
  * New `auth.password.in-url`: sign-in forms submitted with GET, password parameters in links, and the password itself in a URL the browser went to while signing in (a signed-in scan, or a scripted sign-in screen).
  * New `auth.session.in-url`: session IDs in URLs (a value of one of the site's session cookies, the usual session parameters such as `;jsessionid=` and `PHPSESSID=`, ASP.NET's cookieless `/(S(...))/`).
  * New `http.content.sensitive-url`: tokens, API keys, JSON Web Tokens, CSRF tokens, email addresses, and card numbers in URLs. Single-use tokens in reset and confirmation links aren't reported (`http.content.referer-leak` reports pages that send them to other sites).
  * Values are masked; finding locations leave out the query and the session ID.
* A lab for both (`test/labs/urls`): Express's `cors`, Flask-CORS, and nginx, each configured the usual ways right and wrong, over HTTP and HTTPS; PHP's `session.use_trans_sid` and Tomcat's URL rewriting, with their cookie-only twins; and PHP sign-in forms (GET, no method, POST, and a sign-in that redirects with the password in the URL). xenon v0.45.0 adds `cors-prefix-match`, `cors-http-origin`, `session-in-url`, `password-get-form`, and `api-key-in-url`.
* New `apps.wordpress.wp2shell` (`app.wordpress.cve-2026-63030`): WordPress's wp2shell (CVE-2026-63030, CVE-2026-60137, 6.9.0-6.9.4 and 7.0.0-7.0.1), unauthenticated SQL injection leading to code execution. A nested REST batch request shows the sub-request misalignment, then runs a condition through `author_exclude` that only selects (true lists the published posts, false none, twice). Nothing is written; sites before 6.9, which the probe would crash, aren't probed (the version, or the 6.9 REST namespace when it's hidden). Validated on real releases in `test/labs/wp2shell`; xenon v0.44.0 adds `wordpress-wp2shell`.
* `apps.wordpress` checks every WordPress install a site shows, not only the first.
* A Tomcat lab (`test/labs/tomcat`): Tomcat 11.0 and 9.0 (stock; Manager and Host Manager open with the documented example password; with strong passwords; hardened), 8.5.20 with PUT enabled (CVE-2017-12617), and 8.5.23. It confirmed the Tomcat checks (default credentials without locking out a real account, JSP upload on 8.5.20 and not 8.5.23, with every test file removed), and what it found is fixed:
  * Tomcat's error pages identify Tomcat and Java in the stack profile (Tomcat sends no Server header).
  * A version banner is reported once, however many probes show it.
  * Directory listings on Tomcat 9 and later (which encode the title's slashes) are recognized.
  * Tomcat's bundled documentation no longer makes error and internal-address findings (its example exceptions, LDAP names, and addresses), and Java stack frames such as `(Native Method)` aren't taken for ASP.NET.
  * New `app.tomcat.examples`: Tomcat's examples application deployed.
  * Internal addresses that are the scanner's own aren't reported.
* A WordPress lab (`test/labs/wordpress`): WordPress 7.1 and 6.2 (in a subdirectory, plain permalinks) with popular plugins, and a hardened site. What it found is fixed:
  * Plugin path disclosure matched only PHP's HTML errors; the official Docker image shows them as text, so nothing was found there. Both are matched now, warnings included, and seven plugin files that disclose the path in current plugin releases are requested too.
  * Author archives (`?author=N`) are checked for usernames, reported apart from the REST API's list.
  * User enumeration found nothing on WordPress's sign-in form: it now recognizes the `log` field, loads the form's page first for the cookies it sets (WordPress refuses sign-ins without its test cookie), and tries the usernames the site disclosed (up to five).
  * `readme.html` is reported for naming WordPress; it hasn't named the version since 3.x.
  * No more CORS findings on WordPress's REST API, which reflects origins with credentials but treats requests without its nonce as signed out, and no cookie findings on cookies being deleted (WordPress's sign-in page clears its own).
* XML processing injection (`inject.xml`): XPath injection (`inject.xpath`: an XPath error for a quote that a valid continuation doesn't cause, or `count(/*)=1` against a false count, which only XPath evaluates), XInclude (`inject.xinclude`: an include reading `/etc/passwd` or `win.ini`), XSLT (`inject.xslt`: an `xsl:value-of` computing a product, in a template or as a whole stylesheet, with the processor named), and XML injection (`inject.xml`: a character reference and CDATA decoded, or a parse error a comment doesn't cause). Validated on lxml, PHP (libxml2, libxslt), and the JDK (Xerces, Xalan XSLTC) in `test/labs/xml`; xenon v0.43.0 adds `xpath-staff`, `xinclude-notes`, and `xslt-card`.
* XXE is also found when the document isn't shown: an entity naming a file that can't exist, and the parser's error naming it (PHP, the JDK). In-band XXE is validated on the same three stacks.
* OpenAPI documents in JSON are read as JSON: PHP's `json_encode` escapes every slash (`\/`), which the YAML parser rejected, so such documents were skipped.
* Expression language injection (`inject.el`, from `inject.ssti`): SpEL, OGNL (Struts' `%{...}` too), Jakarta EL, MVEL, and JEXL, found where the template syntaxes miss them: the whole value evaluated as an expression (`parseExpression(input)`), `%{a*b}`, the engines' parse exceptions for a broken expression (confirmed by none for a well-formed one), and, at `--level intrusive`, a harmless `Thread.sleep` in each engine's syntax. Validated against the real engines in a Spring Boot app in `test/labs/el`; xenon v0.42.0 adds `el-spel`.
* NoSQL injection (`inject.nosqli`, MongoDB): query operators sent as objects, in JSON bodies and as `name[$op]=x` in query strings and forms (which Express, PHP, and Rack parse into objects), found by MongoDB naming an invented operator in its error, or, with errors hidden, by `$ne` and `$eq` responses (a login's password field gets the same operator: the classic bypass); and JavaScript in `$where`, found by a syntax error, true and false conditions, or (intrusive) a delay that runs once per query. Validated against MongoDB 8.0 behind Express, Flask, and PHP in `test/labs/nosqli`; xenon v0.41.0 adds `nosqli-catalog` and `nosqli-login`.
* OpenAPI documents whose keys a framework sorted (Flask's `jsonify` puts `info` before `openapi`) are recognized; before, only documents starting with their version key were.
* Time-based confirmation requires the delay to grow with what was asked for: a server that stalls the same for one second and two (a cap, or a payload read as something else) isn't reported.
* SQL injection gaps the new lab found, closed and checked against the real databases:
  * Cookies and headers are injection points where the application reads them (`discovery.inputs`): the site's own cookies (not session or anti-forgery ones), headers its responses name in `Vary`, and `X-Forwarded-For`, `Referer`, `User-Agent`, and `Accept-Language`, each set to a random value on the pages it applies to; pages whose response changes become injection points for the injection checks. Before, cookies and headers were sent but never tested.
  * Time-based SQL injection on Oracle (without grants on `DBMS_PIPE`) and SQLite, which have no sleep function: the delay is a recursive query that counts, calibrated to the server with one request and confirmed with a one-second delay.
  * Time-based payloads that close parentheses (function calls, `IN` lists) on PostgreSQL and SQL Server, and work in `INSERT` values (a string comparison MySQL's strict mode accepts, and concatenation for PostgreSQL, Oracle, and SQLite), `ORDER BY`, and `LIMIT`.
  * Boolean-based payloads for `LIKE` patterns (which keep the pattern open), `ORDER BY` (a condition that raises an error when false), and numbers the database computes (`LIMIT 2 -317+317`).
* `test/labs/sqli`: SQL injection validation against real databases (MySQL 8.4, MariaDB 11.4, PostgreSQL 17, SQL Server 2022, Oracle 23ai Free, SQLite), each with ten query contexts in five response styles and four request locations, with parameterized twins; `probe.py` scans them and compares the technique found per endpoint with `expected.json`, which records every known gap and why.
* Safer scanning, from a review of what yawast-ng did that the rewrite had left out:
  * The target follows only redirects to HTTPS and between `www` and the bare domain, and keeps its path; a redirect to another host on the same domain (an identity provider) is noted, not followed. Before, any redirect within the domain moved the whole scan, path and query included. Redirects that only change the path are looked through for a later move to HTTPS.
  * A target with a path is scanned as that application: the crawl stays under its directory, as yawast-ng's did, and `discovery.files` and the wordlists look for files there (and, for known files, at the root too).
  * Tomcat Manager password guessing counts failures per username across Manager and Host Manager, which share Tomcat's lockout realm: at most four, never a credential twice.
  * User enumeration submits each username at most four times per kind of form in the whole scan (below common lockout limits), sampling the random controls more instead, and tries password reset forms only with `--username` accounts, so guessed addresses (`admin@` the domain) get no reset email.
  * MySQL time-based SQL injection payloads run `SLEEP()` once, in a derived table, whatever rows the query examines: `AND SLEEP(n)` slept once per row (minutes on a table scan) or not at all.
  * A test file a server accepted by PUT but didn't run as a JSP is deleted (`apps.tomcat.put`).
  * The crawler skips installers, disk images, and archives (`.exe`, `.msi`, `.dmg`, `.iso`, `.tar`, ...).
* Fewer wrong results, from the same review:
  * Command injection proves execution with shell arithmetic (`echo yw$((a+b))` must print the sum), so a page that strips shell characters and echoes the input back is no longer reported as certain command injection; for Windows `cmd`, a marker right after the word `echo` (the payload reflected) doesn't count. PowerShell (`;` and the same arithmetic) is tried on Windows stacks, and a `${IFS}` variant reaches commands that filter spaces.
  * Requests that fail in transport are retried (twice, with backoff): `GET`, `HEAD`, and `OPTIONS` after a reset or dropped connection, others only when the connection was never made; timeouts aren't retried. Requests that still got no response are counted in the report (`stats.failed_requests`, report schema 1.6.0) and its summary.
  * A soft-404 baseline whose requests failed is fetched again on the next probe instead of being missing for the rest of the scan, which made every answer in that directory a "found" file; until it's fetched, probes don't count as found.
  * A version banner that hides its patch level (`Apache/2.4` with `ServerTokens Minor`, `Apache/2` with `ServerTokens Major`) is no longer reported outdated or unsupported unless its whole line is end of life.
  * Subdomain enumeration recognizes a wildcard CNAME, including one to a deleted resource (which made every name in the list look like a dangling subdomain), samples a wildcard's rotating address pool again before keeping a name, and gives `dns.takeover` the wildcard once instead of every name it answers for.
  * F5 BIG-IP cookies are reported only when they hold an internal address (private, loopback, link-local, or CGNAT), as in yawast-ng.
  * Missing CAA records aren't reported when a CAA lookup on the way up the tree failed: certificate authorities refuse to issue then.
* Passive checks and smaller features restored, from the same review:
  * Cookies Go's parser rejects (PHP's `cart[items]`, JSON values) are read leniently and checked like any other, instead of being skipped silently.
  * `http.headers.x-frame-options.invalid`: an X-Frame-Options value browsers ignore (`ALLOWALL`, conflicting values) without CSP `frame-ancestors`.
  * `http.content.insecure-link`: HTTPS pages linking to the site over plain HTTP, once per site, as yawast-ng's `HTTP_INSECURE_LINK`.
  * `http.headers.cache-control.personal-cacheable`: in signed-in scans, pages showing the account's name that shared caches may store.
  * Version banners on error pages (`Server`, `X-Powered-By`) are reported like those on other pages; error responses with a 4xx status (a 400 with a stack trace) are checked for error messages too, and the samples kept are distinct errors, not the first 200 of one.
  * Soft-404 pages that change with the name asked for ("did you mean...") are recognized by their similarity to the not-found page (90%, as yawast-ng judged), so they aren't reported as found files.
  * `http.not-found` observation: how the server answers paths that don't exist (404, other errors, or a soft 404), as yawast-ng reported.
  * PHP's version on a phpinfo() page is checked for currency (where `expose_php=Off` hides it from headers), and `phpinfo.php` and `info.php` are tried in crawled directories; `software.versions` now runs last, so versions from pages later checks fetch count.
  * WordPress's version is read from `wp-login.php`'s core styles when the generator tag and `readme.html` are gone.
  * JavaScript bundles over 2 MiB are checked for libraries from their start (where library banners are), not skipped.
  * Tomcat is recognized by its default error page when it doesn't name itself, and distribution builds (`Apache Tomcat/9.0.31 (Ubuntu)`) are reported as tentative.
  * Signing in follows the target page's "Log in" link before trying common paths, which now include ASP.NET Identity's, Magento's, and others.
  * The crawl follows redirects whatever the response's content type.
  * Internal-address findings show the text around the address.
  * DNS: Shodan and Censys links for each public address, DNSKEY key sizes, and SRV records that say a service isn't offered.
  * Opt-in `network.ports`: yawast-ng's scan of the 999 most common TCP ports, recorded as `network.port` observations.
  * Opt-in `http.methods.probe`: which methods the server accepts without advertising them (after an invented method, to rule out servers that accept anything), and `http.methods.put-writable` when PUT stores a file (a random name, deleted again).
  * Opt-in `http.hsts.preload`: the domain's HSTS preload status from hstspreload.org.
* Wider injection testing, from the same review:
  * Forms are sent as a browser sends them: checkboxes only when checked, one radio button per group (the checked one, or the first), a select's selected (or first) option, a textarea's text, and one submit button. Before, every radio value and unchecked checkbox was sent, which can fail a form's validation for every test.
  * Every field that reaches the server is tested, checkboxes, radio buttons, selects, and date, range, and color inputs included, not only text-like ones.
  * Open redirects are tested in every query and form parameter, with the plain URL for parameters whose name or value doesn't suggest a redirect (`service=`, `RelayState=`, `dest_path=`), and every bypass for those that do, as yawast-ng tested every parameter.
  * SQL errors are recognized when the page escapes them: HTML entities (`near &quot;'&quot;`), JSON escapes (`near \"'\"`), and tags (PHP's `<b>Warning</b>:`); `mysqli_`/`pg_` function warnings, and IBM DB2, Sybase, Informix, Firebird, and Microsoft Access errors are recognized too.
* Deeper certificate checks, from the same review:
  * When Go's TLS can't complete a handshake (SSL 3.0 only, a DSA certificate, DHE or Camellia suites alone), the certificate is read from the server's handshake and judged anyway, instead of the certificate checks not running.
  * A server with both an RSA and an ECDSA certificate has both judged; findings about the second say which it is.
  * Behind DNS round robin, the TLS tests connect to one address (IPv4 first), so their results describe one server, and the certificate at each other address is judged too.
  * Certificates under Symantec's old PKI are named in the untrusted finding, and chains to Symantec roots still in a system store are reported as distrusted.
  * `tls.cert.debian-weak-key` (critical): keys from Debian's broken OpenSSL (CVE-2008-0166), checked against Debian's lists given with `--debian-weak-keys`.
  * `test/labs/legacy-tls`: OpenSSL servers with a DSA certificate and DHE-DSS suites alone, and with both RSA and ECDSA certificates.
* Reaching more servers, from the same review:
  * The scan's requests offer every TLS version from 1.0 and every cipher suite Go implements, RSA key exchange and 3DES included, so servers that offer only those (older IIS, load balancers, appliances) are scanned instead of failing the handshake and aborting the scan; RSA keys under 1024 bits are accepted too, for the TLS checks to report.
  * Requests send a browser's `Accept` and `Accept-Language` headers unless a check sets its own: a Chrome User-Agent without them is a common bot signal that gets challenge pages instead of the site.
  * `--proxy` takes a bare `host:port` (as HTTP), and `--header` takes yawast-ng's `Name=Value` form when the text isn't `Name: value`.
* A safety filter, at every level, for requests that look like they do harm beyond the test: deleting data, signing out, changing a password or email address, paying, sending invitations, or restarting or reconfiguring the server. Requests are judged by their method (DELETE, including `_method` and `X-HTTP-Method-Override` overrides), the words of their paths, parameter names, and action parameters (`action=delete`), their forms' submit buttons and labels, API operation names and summaries, GraphQL mutation names, and whether the page asks for confirmation (`confirm()`, `data-confirm`), with some words in other languages. Such links aren't followed, and such forms and API requests aren't tested or submitted, with a note naming each. Before, only sign-out links were avoided, by their path, and only the CSRF check skipped destructive-looking forms. `--destructive` lifts the filter for disposable test systems (sign-out links are still avoided).
* OpenAPI PUT and PATCH operations are tested at `--level intrusive`, like POST; DELETE operations are read too, but held by the safety filter unless `--destructive` is given.
* SOAP services are tested from their WSDL (`discovery.wsdl`): documents found on the site, asked for from likely SOAP endpoints (`.asmx`, `.svc`, `.jws`, `/services/`, `/ws/`, `/soap/`) with `?wsdl` (and `?singleWsdl` for WCF), or given with `--wsdl` (files or URLs, tested on the target). WSDL 1.1 with SOAP 1.1 and 1.2 bindings, document and RPC style, and imported WSDL and schema documents on the same host. Each operation becomes a sample envelope whose elements every injection check tests, XXE included; operations named like reads are tested at the default level, others at `--level intrusive`. An endpoint on another host than the WSDL's (an internal name behind a proxy) is moved to the WSDL's host. A WSDL found on the site is reported as a published API description. Checked against PHP's SoapServer and Python's spyne in `test/labs/soap`.
* CSRF token validation also covers tokens sent in a header (`X-CSRF-Token`, `X-XSRF-Token`, `X-CSRFToken`, ...): the state-changing requests a JavaScript app sends while rendered are replayed with the cookies the browser had, as captured, with the token altered, and (for POSTs without an Authorization header) as a cross-site form would send them: no token header, another site's Origin, a simple content type (a JSON body as `text/plain`). Accepted cross-site is `http.csrf.token-not-validated`; accepted only with an altered token, the header's presence being the only protection, is `http.csrf.header-not-validated` (low). Checked against Django's and Flask-WTF's `X-CSRFToken` support in `test/labs/csrf`.
* CSRF token validation (`http.csrf.validation`, `--level intrusive`): POST forms that carry an anti-CSRF token are submitted with the real token, an altered one, and none, each after fetching the form fresh (with the cookies it sets) and with a browser's Origin and Referer, and a form the server accepts either way is reported (`http.csrf.token-not-validated`, saying which). A server that rejects the real token too, or doesn't take the POST, isn't reported, and forms that look like deleting, signing out, or paying aren't submitted. Checked against Django and Flask-WTF in `test/labs/csrf`.
* Client-side prototype pollution (`inject.prototype-pollution`): pages with scripts are loaded in the headless browser with `__proto__[x]`, `__proto__.x`, `constructor[prototype][x]`, and `constructor.prototype.x` in the query string and the fragment, and it's reported when the page's own scripts set the named property on `Object.prototype` (`inject.prototype-pollution.client`). Checked against jquery-deparam 0.5.1 (CVE-2021-20087) and 0.5.3 in `test/labs/prototype-pollution`.
* DOM sinks beyond HTML and navigation: URL data, or a web message whose handler doesn't check the sender, written to `document.cookie`, Web Storage, a WebSocket's host, or `document.domain`. Static analysis reports leads (`inject.dom.cookie.flow`, `.storage.flow`, `.websocket-url.flow`, `.document-domain.flow`); the browser check (`--enable inject.dom.browser`) confirms them (`inject.dom.cookie`, `.storage`, `.websocket-url`, `.document-domain`). Unchecked web messages are a new source for every sink: the browser check sends messages that claim another origin, so handlers that check the sender reject them, and reports only pages another site could message (framed, or opened without COOP severing it).
* Client-side template injection (`inject.csti`): on pages that use AngularJS or Vue, GET parameters are sent a template expression (`{{a*b}}` with random numbers); when it comes back raw, the page is loaded in the headless browser, and it's reported only when the rendered page shows the product, with the framework and its version. Without a browser, raw reflections are noted. Checked against AngularJS 1.8.3 and 1.5.8 and Vue 2.7 and 3.5 in `test/labs/csti`.
* `--level dangerous`, above `intrusive`, for checks that confirm a vulnerability by triggering it, which can crash a service or leave it unstable even with a harmless payload. It is for test and lab systems only: yawast prints a warning naming the dangerous checks in the scan, the report records the level (`level`, report schema 1.6.0) and says so in text, Markdown, and HTML output, and `yawast mcp` never allows it. Naming a check exactly doesn't lift the level cap. No check uses it yet.
* Spring4Shell (CVE-2022-22965): `apps.spring4shell` adds parameters that bind, through `class.module.classLoader`, to Tomcat's access log valve (the setting the public exploit rewrites), with values that can't be set, and unknown properties as controls, so nothing changes on the server. It reports only when the whole path is open; when parameters reach the class loader but not the valve (a Spring Boot JAR, Tomcat 9.0.62 or later), it notes that Spring lacks the fix instead. Checked against a lab of five real servers.
* `test/labs/`: Docker labs of real vulnerable and fixed software for the checks that report CVEs (React2Shell, Spring4Shell), with scripts that send the checks' probes and compare the verdicts.
* React2Shell (CVE-2025-55182, and CVE-2025-66478 for Next.js): on Next.js App Router pages, `apps.react2shell` sends four Server Action requests whose Flight references show whether the server resolves properties through the prototype, reaching `Function` (never called), the step the public exploit relies on. It reports only when all four agree, so it doesn't mistake newer React's error for any reference, or a site's own errors, for the flaw; nothing runs on the server. Checked against Next.js 15.5.6 and 16.0.6 (vulnerable), and 15.5.7, 16.0.7, and 16.5.0 (fixed). Sites on Vercel and Netlify, whose runtimes block the exploit, get a note instead. The stack profile now recognizes the App Router (`Vary: next-router-state-tree`, `self.__next_f`).
* Active JWT tests (`http.jwt.forgery`): requests that carried a JSON Web Token, in a header or a cookie, are replayed with forged tokens, with the same claims, and those the server accepts are reported: a wrong signature (`http.jwt.signature-not-verified`), `alg: none` (`http.jwt.none-accepted`), a key embedded in the token's `jwk` header (`http.jwt.embedded-key-accepted`), and an empty key selected by a `kid` path to `/dev/null` (`http.jwt.kid-path-traversal`). The evidence includes the real and malformed tokens' exchanges for comparison. Tokens given with `--header` or `--cookie` work too.
* Signed-in scans test session handling, in a session of their own (the scan's is never signed out): `auth.session.fixation` (the session ID from before signing in still works after it) and `auth.session.logout` (the session still works after clicking the application's sign-out control). Whether a request is signed in is judged on the page signing in led to, or `--login-check-url`.
* New passive findings: missing or unrecognized cross-origin isolation headers (`http.headers.cross-origin-isolation.missing` and `.invalid`: COOP, COEP, CORP), a cookie set twice in one response (`http.cookies.duplicate`), a password kept in a cookie, found by its name or by the sign-in password in its value, plain, URL, or Base64 encoded (`http.cookies.password`, with the value masked in evidence), and pages whose referrer policy sends their full URL, query string included, to other sites (`http.content.referer-leak`).
* The default User-Agent follows the pattern of earlier YAWAST releases again: a current Chrome User-Agent with `yawast/<version> (like YAWAST/0.11.0/PY)` in it, so sites serve what browsers get and filters written for earlier versions still match. Downloads of data files (version data, retire.js, wordlists) send `yawast/<version> (like YAWAST/0.11.0/PY)` instead of Go's default.
* Boolean-based SQL injection findings carry all the evidence: the false condition's request and response, plus the true condition's and the original value's (as `evidence.related`, each labeled), with where the responses differ marked, and the body lengths. Before, only the false condition was kept.
* `--format html` (and `yawast report --format html`): a self-contained report for people, with each finding's description, impact, remediation, and evidence (the HTTP request and response as raw messages, the matched text marked, copy buttons), ready for a penetration test report; it prints cleanly.
* Every rule has a page on yawast.com (`/rules/<rule-id>/`) with what it means, how yawast finds it, and how to fix it; the most common findings also explain their impact, with fixes for common platforms. SARIF results link to these pages, and rules gain optional `impact` and `details` (report schema 1.6.0).
* Fixed: the website's rule and check lists showed only part of the list, because some descriptions mention HTML elements.
* Releases carry build provenance (`gh attestation verify`) for the archives, the checksums, and both container images; the GitHub Action verifies it when it installs yawast.
* The JSON report's schema is published at https://yawast.com/schema/report.json.
* Authenticated scans watch the session: when it's lost (it expired, or a request ended it), yawast signs in again and retries the request, and reports how often that happened; a session it can't restore marks the report incomplete. `--logged-out-match`, `--login-check-url`, and `--logged-in-match` describe how an app shows it.
* `--profile app` (and the action's `profile` input) tests the application only, for an app the CI job runs itself: deployment checks (TLS, DNS, HTTPS and HSTS, server banners, proxies and caches) and deployment findings are left out, and the report says so.
* A target on the scanning machine (`localhost`, loopback addresses) is scanned without a rate limit unless `--rate` is given, with a note in the report.

## 0.15.0 - 2026-12-05

This release focuses on using yawast in CI pipelines, and adds a significant
number of new checks, including API testing and several new injection types.

**CI and automation**

* A GitHub Action (`uses: adcaudill/yawast2/action@v0.15.0`): installs the matching release (checksum verified), scans, writes SARIF and a job summary from one scan, and fails on findings at or above `fail-on`.
* Container images for linux/amd64 and linux/arm64: `ghcr.io/adcaudill/yawast` (distroless, non-root) and its `-chrome` tags with Chromium for the browser checks.
* `--config` reads settings from a YAML file (flag names as keys, plus `target` and `ignore`; `${NAME}` expands environment variables; command-line flags win).
* Ignore rules (`ignore:` in the config file, or `--ignore-file`): by fingerprint, rule pattern, and URL, each with a reason and an optional expiry date. Ignored findings stay in the report, marked with a `suppression` (and suppressed in SARIF), and don't count toward `--fail-on`.
* `--baseline <report.json>`: findings in a previous report are marked `unchanged`, others `new` (`baseline_state`, and SARIF's `baselineState`); only new findings count toward `--fail-on`, and text output lists only new ones.
* `--include-url` and `--exclude-url` limit the URLs on the target's site that the scan requests (path prefixes, or `re:` regular expressions), enforced for the crawler and every check; refused requests are counted in the report (`stats.out_of_scope_requests`).
* `--wait <duration>` keeps trying the target before scanning, for CI jobs that just started the application.
* New output formats: `markdown` (a summary for `$GITHUB_STEP_SUMMARY` and pull request comments) and `junit` (for GitLab, Jenkins, and Azure DevOps test reports). `yawast report <report.json> --format <format>` renders a saved JSON report in any format, so one scan can produce SARIF, a summary, and JUnit XML.
* Report schema 1.5.0 adds `findings[].suppression`, `findings[].baseline_state`, and `stats.suppressed`, `stats.unchanged`, and `stats.out_of_scope_requests`.

**APIs**

* APIs known only from their descriptions are tested for injection: the GET and POST operations of OpenAPI and Swagger documents found during the scan, including those Swagger UI pages show (new check `discovery.openapi`), and the query fields of GraphQL schemas that answer introspection (arguments sent as variables, tested at the safe level; mutations are never sent).
* `--openapi` (files or URLs) and `--graphql-schema` (SDL or an introspection result, at `--graphql-url`) test APIs from description files; an OpenAPI document is read for the target whatever servers it names.
* New check `http.graphql`: GraphQL endpoints that answer introspection queries (`http.graphql.introspection`), with each endpoint found recorded as a `graphql` observation.
* New file probes for published API descriptions: OpenAPI and Swagger specifications, and Swagger UI (`http.files.api-description`).

**Injection testing**

* New injection checks: path traversal and local file inclusion (`inject.path-traversal`), server-side template injection (`inject.ssti`), CRLF injection into response headers (`inject.crlf`), and XML external entities (`inject.xxe`, including JSON endpoints that also parse XML).
* Identifiers in URL paths (`/item/42`) and OpenAPI path parameters are tested by every injection check (new check `discovery.path-params`).
* Multipart forms are sent as multipart/form-data (they were sent URL-encoded), and multipart and XML request bodies (captured from rendered pages, or described by OpenAPI) are tested by every injection check.

**New checks**

* `http.https`: plain HTTP served without a redirect to HTTPS (`http.https.no-redirect`), or no HTTPS at all (`http.https.missing`); and `http.headers.hsts.weak`: an HSTS max-age below 180 days, 0, or missing.
* Secrets the site gives away: credentials in pages, scripts, and source maps (`content.secrets`: `http.content.secret`, `http.content.api-key`, values masked), published source maps (`js.source-maps`), and weak JSON Web Tokens the site issues (`http.jwt`: alg `none`, a common HMAC secret, no expiry).
* File probes for credential files and private keys (`http.files.credentials`), debug tooling (the Werkzeug console, Spring Boot Actuator, the Symfony profiler, Laravel Ignition), administration consoles (phpMyAdmin, Adminer, Jenkins, Grafana, Kibana, Solr; an open Jenkins script console or Solr admin API is critical or high), and Rails' `/rails/info` pages.
* `apps.debug-mode`: framework debug pages (Django, Rails, Symfony, Laravel, Werkzeug), including the not-found pages the scan triggers.
* `http.host-header`: a forged `Host` or `X-Forwarded-Host` written into links or redirects; `http.cache-poisoning`: web cache poisoning through unkeyed headers (using cache-busting URLs, so no real page is affected).
* Cookies: prefixes that browsers reject, and session cookies shared with subdomains; `http.csrf`: forms without CSRF tokens when session cookies lack SameSite.
* `http.security-txt`: a missing, expired, or incomplete security.txt.
* DNS: zone transfers (`dns.zone-transfer`), and subdomain takeover (`dns.takeover`: CNAMEs to deleted cloud resources or unregistered domains, for the host and enumerated subdomains, which now include names whose CNAME does not resolve).
* TLS: `tls.cert.p256-ca`, a certificate chain through a CA key using ECDSA P-256, which Chrome stops trusting on March 15, 2027 ([announcement](https://blog.google/security/keeping-https-connections-safe-in-chrome/)).

**Fixes**

* Credentials given with `--header` (Authorization, and headers named like keys, tokens, or sessions) and `--cookie` were written unredacted into reports' request evidence; they are now redacted, in responses too (pages that echo them).
* Selecting checks with `--checks` (such as `'http.*'`) left out fetching the target, so they found nothing; required checks now always run.

**Other**

* Text output is colored in a terminal: severities, titles, and section headings. It stays plain when piped or written to a file, or when `NO_COLOR` is set. The summary says "1 finding", not "1 findings".
* `yawast checks list --json` includes each check's technology requirements (`requires`).
* A new website, [yawast.com](https://yawast.com), with documentation for every command, CI, and MCP, and generated check and rule references.

## 0.14.0 - 2026-12-05

yawast has been rewritten in Go, as a single static binary built for automation:
CI pipelines and AI agents first, humans too. See `dev-docs/parity.md` for a
check-by-check comparison with yawast-ng.

**Scanning and output**

* Commands: `yawast scan` (websites), `yawast tls` (any TLS service, including STARTTLS), `yawast dns`, `yawast mail`, and `yawast mcp`.
* Selectable checks (`--checks`, `--tags`, `--exclude`, opt-in checks with `--enable`) and intrusiveness levels (`--level passive|safe|intrusive`).
* Output as text, JSON (versioned schema), streaming JSONL, and SARIF, with stable rule IDs, finding fingerprints, and `--fail-on` exit codes. Observations (technologies, TLS details, DNS and mail records) are kept apart from findings.
* Follows the target's redirects (HTTP to HTTPS, www), as yawast-ng did.
* `--proxy` (http, https, socks5) for all HTTP traffic, `--rate`, `--max-time`, and `--max-pages`.
* Stack-aware scanning: probes the identified technology stack rules out (PHP file names on an ASP.NET site, Windows payloads on Linux) are skipped, and noted; `--stack off` and `--assume`.
* Targeted testing of a single request without a crawl (`--data`, `--method`, `--param`).

**Discovery**

* Parallel crawler seeded from robots.txt and sitemaps, with coverage notes.
* Client-rendered applications are loaded in headless Chrome (`--render`), and the API requests they make become injection points (query, form, and JSON bodies).
* Authenticated scanning: sign in through the browser (`--login-user`, `--login-password`), for HTML forms and script-driven sign-ins.
* yawast-ng's wordlists for file and directory discovery (opt-in), sensitive files and backups, `.DS_Store` parsing, directory listings, and linked phpinfo() pages.

**Active testing**

* SQL injection (error, boolean, and time-based), cross-site scripting, command injection, open redirects, and DOM-based XSS (static analysis, and browser confirmation as an opt-in check).
* User enumeration through login and password reset forms, including script-driven ones.
* Application checks for Tomcat (versions, Manager default credentials, PUT and CGI RCE), PHP-FPM (CVE-2019-11043), Struts, Jira, ASP.NET, Telerik, Rails, and WordPress.

**Passive checks**

* Security headers, cookies, CORS, Content-Security-Policy evaluation (not just presence), HTTP methods, error messages, internal IP disclosure, vulnerable JavaScript libraries (Retire.js data), and outdated or unsupported software (current_versions data).

**TLS**

* Rebuilt TLS checks: certificate and chain validation against Mozilla's root store (with distrust dates), revocation, Certificate Transparency, protocol and cipher suite enumeration with its own ClientHellos, key exchange groups, protocol features, and implementation vulnerabilities (including Heartbleed, ROBOT, and POODLE), for HTTPS and any other TLS service.

**DNS and mail**

* DNS records, CAA, DNSSEC, SRV and subdomain enumeration, and network owners (embedded IP-to-ASN data).
* `yawast mail`: MX records, SPF (evaluated across includes, with lookup limits), DMARC, DKIM keys at common selectors, MTA-STS, TLS-RPT, DANE, BIMI, each MX host's SMTP service and TLS configuration, an opt-in open relay test, and the domain's submission, IMAP, and POP3 endpoints.

**AI agents**

* `yawast mcp`: an MCP server whose tools list checks, rules, and options, run scans (targeted or full), and return results and evidence, within limits set by whoever runs it (`--allow-target`, `--max-level`).

**Not carried over**

* The plugin system, replaced by compiled and declarative checks.
* HSTS preload lookups, which sent the domain to a third-party service.
* Open port scanning (`--ports`), deferred for now.

## 0.13.0 - Not Released

This version of yawast-ng was not released; its work continues in yawast 0.14.0.

* Added SQL Injection scanning, via the `--injection` option.
* Added Cross-Site Scripting scanning, via the `--injection` option.
* Added Command Injection scanning, via the `--injection` option.
* Added Open Redirect scanning, via the `--injection` option.
* Added plugin system. See the plugins page in the project documentation for details.
* Added automatic session creation. Added new `--password` option to specify the password to use to login.
* Added collection of potential injection points. These are available to plugins via a hook or JSON output.
* Reduced memory usage by approx. 30% + approx. 275MB.
* Added support for configuration settings in `~/.yawast-ng.json` (see Usage page in the documentation).
* Use `sitemap.xml` to establish initial spider URL list, when available.
* Reduce memory usage when not using the `--output` option.
* Improve performance of ASN data lookups.
* Automatically detect PHP pages instead of relying on the `--php_page` option.
* Automatically detect password reset pages instead of relying on the `--pass_reset_page` option.
* Replaced `Feature-Policy` with `Permissions-Policy` in the HTTP header checks.
* Added X-XSS-Protection Is Deprecated check.
* Changed the logic for random file names to use a deterministic hash of the URL, to create consistent results.
* Bug: Fix a failure to save the output file when an existing file already exists.
* Bug: Fix an issue with saving TLS details in JSON output when using `--internalssl`.
* Bug: Fix an issue where some relative links were not being followed during the spidering process.
* Bug: Fix an issue with CT Log data processing.
* Bug: Fix version checks and error message detection failing when used in an environment with no internet access.

## 0.12.1 - 2025-04-04

* Restore the Internal TLS Scanner.
* Assorted maintenance.

## 0.12.0 - 2025-04-03

YAWAST has become yawast-ng, and been substantially updated.

## 0.11.0 - 2020-01-02

* #164 - Apache Tomcat Version Detection via 406 Not Acceptable
* #181 - HSTS Preload Checking (via HSTSPreload.com API) 
* #192 - Check for Missing Cache Control Headers 
* #306 - External JavaScript Lacks SRI
* #308 - Telerik UI for ASP.NET AJAX RadAsyncUpload Enabled
* #312 - Make JSON Storage More Efficient
* #313 - Improve File Search for Misconfigured Servers
* #319 - Enumerate HTTP Methods

## 0.10.0 - 2019-12-10

* #194 - Check for Duplicate HTTP Headers
* #261 - Bump sslyze from 2.1.3 to 2.1.4
* #272 - Basic Jira Detection
* #274 - Check for .DS_Store Files
* #285 - Add support for multiple cookies
* #288 - Add detection of CVE-2019-11043 (PHP RCE)
* #291 - Bug: IP Address Check Returns HTML

## 0.9.0 - 2019-09-04

* #20 - Check for common backup files
* #207 - Specify JWT Similar To Cookie
* #235 - WordPress Plugin Local Path Disclosure
* #244 - Check for common files with phpinfo()
* #264 - Add new version command
* #237 - Bug: Connection error in check_local_ip_disclosure

## 0.8.3 - 2019-08-19

* #238 - Bug: Error with WWW Redirect Detection

## 0.8.2 - 2019-08-16

* #229 - Bug: No attribute 'is_absolute' on DNS information collection

## 0.8.1 - 2019-08-15

* #226 - Bug: TLS Redirect Failure
* #227 - Bug: Improperly Handled SSL Labs Error

## 0.8.0 - 2019-08-15

YAWAST has been completely written, and has moved from Ruby to Python.

## 0.7.2 - 2019-05-13

* #166 - Detect WWW/Non-WWW domain redirection
* #168 - SSL Labs: Add Supports CBC Field
* #170 - When checking HEAD, follow redirects
* #172 - Check for Apache Tomcat version via 404
* #173 - Check X-Powered-By for PHP Version
* #174 - SSL Labs: Add 1.3 0-RTT Support Field
* #169 - Bug: Error in connecting to SSL Labs
* #176 - Bug: NoMethodError (match?) in older versions of Ruby

## 0.7.1 - 2019-05-07

* #37 - Batch Scanning Mode
* #165 - Add check for Referrer-Policy & Feature-Policy headers
* #167 - SSL Labs: Add Zombie POODLE & Related Findings

## 0.7.0 - 2019-04-19

* #38 - JSON Output Option via `--output=` (work in progress)
* #133 - Include a Timestamp In Output
* #134 - Add options to DNS command
* #135 - Incomplete Certificate Chain Warning
* #137 - Warn on TLS 1.0
* #138 - Warn on Symantec Roots
* #139 - Add Spider Option
* #140 - Save output on cancel
* #141 - Flag --internalssl as Deprecated
* #147 - User Enumeration via Password Reset Form
* #148 - Added `--vuln_scan` option to enable new vulnerability scanner
* #151 - User Enumeration via Password Reset Form Timing Differences
* #152 - Add check for 64bit TLS Cert Serial Numbers
* #156 - Check for Rails CVE-2019-5418
* #157 - Add check for Nginx Status Page
* #158 - Add check for Tomcat RCE CVE-2019-0232
* #161 - Add WordPress WP-JSON User Enumeration
* #130 - Bug: HSTS Error leads to printing HTML
* #132 - Bug: Typo in SSL Output
* #142 - Bug: Error In Collecting DNS Information

## 0.6.0 - 2018-01-16

* #54 - Check for Python version in Server header
* #59 - SSL Labs: Display Certificate Chain
* #109 - DNS CAA Support
* #113 - Better False Positive Detection For Directory Search
* #115 - Add dns Command
* #116 - Add option '--nodns' to skip DNS checks
* #117 - Show additional information about the TLS connection
* #118 - Add check for CVE-2017-12617 - Apache Tomcat PUT RCE
* #120 - Add Docker support
* #122 - SSL Labs API v3
* #125 - Add new search paths for Struts Sample Files
* #129 - Bug: DNS Info fails if MX record points to a domain without records

## 0.5.2 - 2017-07-13

* #107 - Current version check
* #111 - Display cipher suite used when running the SWEET32 test
* #110 - Bug: SWEET32 test doesn't properly force 3DES suites

## 0.5.1 - 2017-06-26

* #106 - Bug: SWEET32: Incorrect Request Count

## 0.5.0 - 2017-04-05

* #35 - Add check for SameSite cookie attribute
* #53 - Added checks for .well-known URLs
* #75 - Use internal SSL scanner for non-standard ports
* #84 - Improve the display of ct_precert_scts
* #86 - Add check for Tomcat Manager & common passwords
* #87 - Tomcat version detection via invalid HTTP verb
* #88 - Add IP Network Info via api.iptoasn.com](https://api.iptoasn.com/)
* #90 - Add HSTS Preload check via HSTSPreload.com](https://hstspreload.com/)
* #91 - Enhanced file search
* #96 - Scan for known SRV DNS Records
* #97 - Search for Common Subdomains
* #100 - Check for missing cipher suite support
* #102 - Use SSLShake to power cipher suite enumeration
* #76 - Bug: Handle error for OpenSSL version support error
* #98 - Bug: SWEET32 Test Fails if 3DES Not Support By Latest Server Supported TLS Version
* #99 - Bug: Cloudflare SWEET32 False Positive
* #101 - Bug: SWEET32 False Negative
* #103 - Bug: Scan fails if HEAD isn't supported
* Various code and other improvements.

## 0.4.0 - 2016-11-03

* #66 - Thread directory search for better performance
* #67 - Make "Found Redirect" optional
* #69 - False positives on non-standard 404 handling
* #73 - Use `--internalssl` when host is an IP address
* #64 - Add check for secure cookie on HTTP host
* #45 - Access Control Headers Check
* #65 - Bug: Output redirection doesn't work correctly
* #70 - Bug: Handle scans of IP addresses
* #72 - Bug: internalssl & Scanning IPs Fails

## 0.3.0 - 2016-09-15

* #61 - SSL Session Count: force 3DES suites
* #23 - Add check for HTTP to HTTPS redirect
* #63 - Rename `--sslsessioncount` to `--tdessessioncount`

## 0.2.2 - 2016-09-07

* #55 - Add Protocol Intolerance information. 
* Update `ssllabs` required version to 1.24.0 to correct issue with new SSL Labs API release.

## 0.2.1 - 2016-09-03

* Initial Public Release
