# How yawast compares

`parity.md` made sure the rewrite kept what yawast-ng did. This file looks
outward: what the other tools people use for DAST in CI check, how yawast
compares, and what to build next. It's grouped by topic, so it's clear where
yawast leads, where it's level, and where it's behind. `commercial.md` does
the same for commercial DAST products sold for CI.

## The tools

| Tool | Version read | Why it's here |
|---|---|---|
| **yawast** | main, 2026-12-16 | 205 checks, 553 rules |
| **ZAP** | docs, 2026-12-05 (263 rules, 740 alert IDs) | The default OSS DAST tool, with GitHub Actions for baseline, full, and API scans |
| **Burp Scanner** | issue list, 2026-12-15 (184 issue types) | The industry standard, and the tool yawast should complement for pentesters |
| **Nuclei** | templates v10.5.4, engine v3.11.1 | The default for known vulnerabilities and exposures; also has a DAST (fuzzing) mode |
| **Wapiti** | 3.3.7 (2026-12-11) | The other maintained OSS crawler-and-fuzzer scanner |
| **Nikto** | 2.6.1 (2026-07-31) | The long-standing server scanner; 7,240 path tests, no crawler |

Dastardly, PortSwigger's free CI scanner (reflected XSS, CORS, vulnerable
JavaScript, and a few content-type and cookie checks), is left out: its pages
now redirect to Burp Suite DAST, and it hasn't been updated since 2024.

### Reading the tables

- ✅ checks for it, in the tool's normal configuration.
- 🟡 partly: a narrower version, informational only, off by default, or
  (for ZAP) an alpha rule from the Marketplace. The note says which.
- ❌ doesn't check for it, as far as the tool's own documentation and source
  show.
- **Next** is yawast's to-do: **P1** (users will look for it), **P2**
  (expected of a thorough scanner), **P3** (nice to have), with effort **S**,
  **M**, or **L** as in `parity.md`. A dash means nothing to do.

For ZAP, ✅ means a release or beta rule that the packaged full scan runs
(it installs the beta rules). For Burp, it means an issue type in the
scanner's issue list; PortSwigger doesn't publish which checks find which
issues, so "how" is left out unless documented. For Nuclei, ✅ means a
template exists; most are detection templates for one product or CVE, so
coverage is wide but shallow per class. Nuclei's injection testing needs
`-dast`, which is off by default.

## Summary

| Topic | yawast | Strongest other | Where yawast stands |
|---|---|---|---|
| [Finding what to test](#finding-what-to-test) | Crawl, JS rendering (router tables, forms submitted in the browser), OpenAPI, GraphQL, SOAP, path IDs, cookies and headers, hidden parameters | Burp, ZAP | Behind: no HAR, Postman, or Burp-traffic import |
| [Signing in and sessions (scanner)](#signing-in-and-staying-signed-in) | Browser login (one page or two steps, TOTP, passkeys, recorded scripts, several accounts with roles), HTTP Basic, Digest, and NTLM, TLS client certificates, OAuth2 client credentials, tokens and API keys, accounts in a config file (also offered to MCP agents by name), session recovery, bearer tokens kept current | Burp, ZAP | Level: every gap in signing in closed; behind only on running all checks as each account |
| [Server-side injection](#server-side-injection) | 15 classes, strict confirmation, validated against real software; second-order SQL injection; blind command injection, XXE, and SQL injection out of band | ZAP, Burp | Level on the common classes; further on deserialization, expression language, and code injection (blind without delays); ahead on second-order SQL injection (found where the value is used, even without an error); only yawast tests ReDoS, server-side JSON injection, type confusion, and mass assignment, and CSV formula injection without a callback |
| [Out-of-band and SSRF](#out-of-band-and-ssrf) | Interactsh, opt-in (public or self-hosted): SSRF in band and blind (inputs and headers), cloud metadata, open proxies, Host routing, httpoxy, blind command and code injection, XXE, Log4Shell | Burp, ZAP, Nuclei | Level; ahead on open proxies and Host routing |
| [XSS and client-side](#xss-and-client-side) | Reflected, stored, DOM (static and browser), web messages, CSTI, prototype pollution, WebSocket hijacking | Burp | Level; ahead on WebSockets |
| [Authentication and session findings](#authentication-and-session-findings) | User enumeration, CSRF validation, active JWT (100,000 known secrets, expiry), SAML forgeries, session fixation and sign-out, idle timeout (opt-in), predictable session and CSRF tokens, password policy, default credentials | Burp | Ahead: sign-out, idle timeout, password policy, JWT expiry, and automatic token analysis are yawast's alone; default credentials generic, where Nuclei's are per product |
| [Accounts, end to end](#accounts-end-to-end) | Accounts the scan registers, driven through activation, reset, two-factor, password and email changes, session lists, deletion, and an administrator's actions, with an inbox; lockout and reset-link races, `X-Forwarded-For` lifting a lockout, reset email limits | None | **Alone**: no other tool drives an account through its life |
| [Access control](#access-control) | Pages served without the session, one account's pages reached by another (a second account), 403 bypasses, spoofable client addresses, redirects that carry the page they guard | Burp, ZAP (alpha) | Ahead: the site's own links decide whose a page is, so shared pages aren't reported |
| [Headers](#security-headers) | Thorough, low noise | ZAP | Level; ahead on CSP |
| [Cookies](#cookies) | Thorough, ECB encryption too | ZAP | Ahead |
| [CORS and cross-domain](#cors-and-cross-domain) | Reflected, null, look-alikes, subdomains, http origins, wildcard, JSONP | Nuclei, Burp | Level; ahead on JSONP; Nuclei tries more look-alike variants |
| [HTTP and infrastructure](#http-and-infrastructure) | Cache poisoning and deception, request smuggling and desync (timing; confirmed at dangerous), HTTP/2 (hidden, forbidden fields, H2.TE and H2.CL at dangerous), BREACH, Host header, methods, writable PUT, server clocks, databases open to anyone (port scan) | Burp | Level; ahead on cache deception and BREACH |
| [Information disclosure](#information-disclosure) | Errors, IPs, secrets, versions, sensitive URLs, ViewState, data sent to third parties | ZAP | Ahead: on secrets, and only yawast finds data pages send to third parties |
| [Exposed files and paths](#exposed-files-and-paths) | 96 probes, wordlists, backups, alias traversal | Nuclei, Nikto | Behind on breadth, ahead on precision |
| [Known vulnerabilities and products](#known-vulnerabilities-and-products) | 23 products by version, Retire.js, ~292 CVE probes (D-Link, NETGEAR, TP-Link, ASUS, TRENDnet, Tenda and DrayTek devices, UniFi OS, Unraid, Password Manager Pro, ServiceDesk Plus, Magento, Bitbucket, Jira, Confluence, SmarterMail, GoAnywhere, FortiWeb, Ivanti vTM, CrushFTP, PaperCut, Plex, JFrog Artifactory, Liferay 7.4, TeamCity and WebLogic additions, HFS 3, WordPress page templates, JCE, MONAI Label, and Kibana among the newest) | Nuclei | **Far behind on breadth**; ahead on the CVEs it has, each confirmed without a harmful payload (a callback only for Log4Shell, with `--oob`) |
| [APIs and GraphQL](#apis-and-graphql) | Introspection, suggestions, IDEs, batching, CSRF; SOAP action spoofing; API docs as targets; MCP servers; gRPC; JSON-RPC | Burp, Nuclei | Level; ahead on MCP servers (beside Burp's MCP extension), gRPC, and JSON-RPC |
| [TLS](#tls) | Full protocol, cipher, cert, and vulnerability testing, each vulnerability probe checked against the real vulnerable release in CI; a grade, client simulation, and a remediation plan with each change's cost to clients; the application's other hosts, ticket key rotation, CT against CAA, a certificate calendar | None close | **Far ahead** |
| [DNS and mail](#dns-and-mail) | CAA, DNSSEC, AXFR, name server redundancy, takeover, SPF/DKIM/DMARC, MTA-STS, SMTP | Nuclei | **Far ahead** |
| [CI and reporting](#ci-and-reporting) | SARIF, JUnit, baselines, Action, exit codes; reports framed by PCI DSS, OWASP ASVS, or NIST SP 800-53 | ZAP | Ahead |

## Finding what to test

A scanner can only test what it finds. In CI this matters more than any single
check.

| Capability | yawast | ZAP | Burp | Nuclei | Wapiti | Nikto | Next |
|---|---|---|---|---|---|---|---|
| Crawl links and forms | ✅ | ✅ | ✅ | 🟡 katana, a separate tool | ✅ | ❌ | – |
| Browser crawl of JavaScript apps | 🟡 renders app shells (React, Vue, Angular, Ember), reads routes from router tables and hash links, renders each, and records their API calls; at `--level intrusive`, fills in and submits forms with the requests held in the browser | ✅ client spider | ✅ every crawl, clicks everything | 🟡 headless templates | ✅ Playwright | ❌ | P2 M: crawl by clicking, not only rendering shells |
| API calls read from scripts | ✅ `discovery.script-api`: the calls the code builds (route helpers, services' bases and subclasses, minified router helpers, bases set at run time), from the scripts and the chunks they load; GETs fetched signed in, writes listed | 🟡 URLs written whole in scripts | 🟡 URLs written whole; JS Link Finder (BApp) | 🟡 katana `-jc`, a separate tool | 🟡 URLs written whole | ❌ | P3 M: request bodies from the code's own arguments, for the writes it lists |
| robots.txt and sitemaps | ✅ | ✅ | ✅ | ✅ | 🟡 | ✅ | – |
| Wordlist discovery of paths | ✅ | 🟡 add-on | ❌ | 🟡 templates | ✅ buster | ✅ | – |
| OpenAPI and Swagger | ✅ found or given; real records and accepted values in place of made-up ones | ✅ | ✅ | ✅ | ✅ | ❌ | – |
| GraphQL schemas | ✅ introspection or SDL, input objects' fields too (required fields filled in) | ✅ | ✅ | ❌ | ❌ | ❌ | – |
| SOAP and WSDL | ✅ found, asked for (`?wsdl`), or given (`--wsdl`); WSDL 1.1, SOAP 1.1 and 1.2, imports | ✅ | ✅ | ❌ | ❌ | ❌ | – |
| Postman collections | ❌ | ✅ | ✅ | ❌ (convert to OpenAPI) | ❌ | ❌ | **P1 S** |
| HAR files (from Playwright, Cypress, or a browser) | ❌ | ✅ | ❌ | ❌ | ❌ | ❌ | **P1 S**: lets CI reuse end-to-end tests to reach every screen |
| Proxy traffic (Burp XML, ZAP, proxify) | ❌ | ✅ | ✅ (its own) | ✅ Burp XML, proxify | 🟡 MITM proxy mode | ❌ | **P1 S**: Burp's "Save items" XML, so a pentester can hand yawast what they've already explored |
| IDs in URL paths as inputs | ✅ | 🟡 URL path | ✅ path folders and filename | ✅ path fuzzing | ❌ | ❌ | – |
| Hidden parameters (none of the site's forms or links name them) | ✅ common and site-wide names in batches, each with its own value; kept when the value comes back or the page changes; names the safety filter holds, passwords, and session names never sent (`discovery.params`) | 🟡 Param Digger add-on, run by hand | 🟡 Param Miner extension | ❌ | ❌ | ❌ | – |
| Headers and cookies as inputs | ✅ where the application reads them: the site's cookies, headers named in `Vary`, and common ones, found by changing each, on pages and in forms' answers (`discovery.inputs`); and the headers, cookies, and parameter names a form's script fills in (`discovery.scripted-forms`) | ✅ | ✅ | ✅ | 🟡 | ❌ | P3: headers only logged, never shown (blind), on every page |
| JSON, XML, multipart bodies | ✅ | ✅ | ✅ nested encodings too | ✅ | 🟡 JSON, multipart filenames | ❌ | P3 M: nested encodings (Base64 holding JSON) |

## Signing in and staying signed in

| Capability | yawast | ZAP | Burp | Nuclei | Wapiti | Nikto | Next |
|---|---|---|---|---|---|---|---|
| Cookie or header given | ✅ redacted from reports; per account (bearer, headers, cookie), secrets from the environment, files, or 1Password (`op`), sent only to the account's hosts | ✅ | ✅ | ✅ secret file | ✅ | 🟡 | – |
| Login form (found automatically) | ✅ browser, including script-driven forms and two-step sign-ins (username, then password on the next page or once it's entered), and an administration with its own sign-in (`form.admin_url`) | ✅ | ✅ | 🟡 login templates | ✅ | ❌ | – |
| HTTP Basic, Digest, NTLM | ✅ each an account in `auth`; Digest's challenge remembered, NTLM's connection kept authenticated (`test/labs/http-auth`: Apache, pyspnego) | ✅ | ✅ | ✅ Basic | ✅ | ✅ | – |
| TLS client certificates (mTLS) | ✅ `--client-cert`, PEM or PKCS#12, for every check, gRPC, and the browser (through a local proxy); servers that take any certificate reported (`test/labs/mtls`) | ✅ | ✅ | ✅ | ❌ | ✅ | – |
| Recorded or scripted multi-step logins (SSO, extra fields) | ✅ a Chrome DevTools Recorder recording, or YAML steps, with the account's secrets referenced, through shadow DOM; replayed when the session is lost (validated on Keycloak's OIDC sign-in) | ✅ | ✅ | 🟡 | ✅ Selenium IDE | ❌ | – |
| TOTP second factor | ✅ `totp` in a form account (base32 or `otpauth://`): one input or a row of digit boxes, never a code twice (validated on Gitea) | ✅ | ✅ | ❌ | ❌ | ❌ | – |
| Setting up TOTP on accounts the scan made | ✅ `register: {totp: true}`: the two-factor settings found, the secret read from an `otpauth://` URI, the key shown, or the QR code (decoded), the code entered, recovery codes kept (validated on Gitea, BookStack, Redmine, WordPress Two Factor, Joomla, Keycloak) | ❌ | ❌ | ❌ | ❌ | ❌ | – |
| Second factor bypasses | ✅ pages and API calls reached before the code (any second factor, every level); intrusive, on a registered account: a code step sent with no code or another account's, other ways in on the password alone (Basic, API sign-in, password grant, XML-RPC, emailed link), the app changed before the code, remembered devices, and limits on codes got around | ❌ | 🟡 manual | ❌ | ❌ | ❌ | – |
| Emailed sign-in codes | ✅ intrusive, with an inbox: in the site's answer, used twice, from another sign-in, replaced, or guessed without limit | ❌ | 🟡 manual | ❌ | ❌ | ❌ | – |
| Two-factor (TOTP) implementation flaws | ✅ intrusive, on three accounts registered for it, tested at once beside the rest of the scan: old recovery codes, setup with a wrong code or without the password, sessions kept, code reuse, a wide window, no lockout after thirty wrong codes, recovery code reuse, weak or leaked secrets, secret shown again, turning it off without re-authenticating | ❌ | 🟡 manual | ❌ | ❌ | ❌ | – |
| OAuth2 client credentials (APIs) | ✅ an `oauth2` account: scope, audience, Basic or form client authentication; the token renewed before it expires and when it's refused (`test/labs/oauth2`, Keycloak) | ✅ | ❌ | ❌ | ❌ | ❌ | – |
| Token from a command, refreshed on 401 | ✅ a `command` account: plain or JSON output, any header; run again on a lost token, before `expires_in`, and every `every` (`test/labs/oauth2`) | ✅ script | ❌ | ❌ | ❌ | ❌ | – |
| Detect a lost session and sign in again | ✅ also one that a payload broke (every page fails in it): the parameter that did it is found, and tested signed out from then on; including a single-page app's short-lived bearer token, replaced in captured requests by the current one | ✅ | ✅ | ❌ | ❌ | ❌ | – |
| Registering accounts (opt-in, email confirmation followed) | ✅ up to five, plus-addressed or interactsh addresses, random passwords; the confirmation link followed, later steps, emailed codes, set-password links, and passwordless sign-ups followed; passwords fit to each form's rules; honeypots skipped; each account kept only if it signs in, and used as the scan's account or a peer for access control; forms in a dialog, codes of mixed-case letters (validated on Gitea, BookStack, Redmine, WordPress, Joomla, Keycloak, Mattermost, Wiki.js, Nextcloud, OpenProject, Paperless-ngx, Flarum) | ❌ | ❌ | ❌ | ❌ | ❌ | – |
| Accounts made by invitation (opt-in, on sites without sign-up) | ✅ an account you give invites or adds each user: the form found from its links, menus, and settings, an ordinary role chosen and never an administrator's unless named; taken up by the emailed link, a link shown or copied, or the password typed, emailed, or shown, with the first sign-in's forced change made (validated on 17 apps: BookStack, Redmine, Gitea, WordPress, OpenProject, Joomla, Nextcloud, Paperless-ngx, Flarum, Wiki.js, Mattermost, Ghost, Grafana, Metabase, Directus, n8n, Mealie) | ❌ | ❌ | ❌ | ❌ | ❌ | – |
| Magic-link sign-in (a link or code emailed for an address) | ✅ `magic-link` accounts through the inbox: the link followed only on the target's host, a session required, a new link when the session is lost (validated on Ghost 6 members) | ❌ | ❌ | ❌ | ❌ | ❌ | – |
| Emailed sign-in codes (an inbox the scan reads) | ✅ IMAP, POP3, or interactsh addresses; the code emailed after the password, matched to the account's address and the sign-in's time (validated on Ghost 6) | ❌ | ❌ | ❌ | ❌ | ❌ | – |
| Scan as several users | ✅ any number of accounts with roles (admin, user, guest): each account's pages, crawled as it, tried as every account with no more access, peers both ways, users on admin pages (vertical); the scan's other checks run as the first (validated on Kimai: CVE-2026-28685 both ways) | ✅ | ✅ crawls once per user | ❌ | ❌ | ❌ | P3: run every check as each account, not only access control |

## Server-side injection

yawast's injection tests confirm before reporting (split markers, repeated
boolean rounds, escalating delays with controls), which keeps false positives
low; see `parity.md`. The gaps are classes it doesn't test.

| Class | yawast | ZAP | Burp | Nuclei | Wapiti | Nikto | Next |
|---|---|---|---|---|---|---|---|
| SQL injection, error-based | ✅ every context and location in `test/labs/sqli`, on six databases | ✅ | ✅ | ✅ | ✅ | 🟡 known paths | – |
| SQL injection, boolean-based | ✅ WHERE contexts (LIKE too), ORDER BY, and computed numbers (LIMIT), on six databases (`test/labs/sqli`) | ✅ | ✅ | ❌ | ✅ | ❌ | – |
| SQL injection, time-based | ✅ MySQL, MariaDB, PostgreSQL, SQL Server, Oracle and SQLite (calibrated counting queries), in every context the lab has, INSERT values included (`test/labs/sqli`) | ✅ adds HSQLDB | ✅ | ✅ | ✅ | ❌ | – |
| SQL injection, out of band | ✅ a name lookup from inside the statement, each database's way (Oracle's UTL_INADDR and XMLType, PostgreSQL's dblink, SQL Server's UNC paths and xp_dirtree, MySQL's LOAD_FILE), in expressions that keep the statement whole; finds a query a queue's worker runs later (`--oob`, `test/labs/sqli`) | ❌ | ✅ | ❌ | ❌ | ❌ | – |
| SQL injection, second-order | ✅ intrusive: text with quotes and a marker after each one, stored through every input, then the site's pages fetched again. A database error quoting the marker names the input and the page that uses it (certain). Edit forms are switched between the quotes and the quotes doubled, twice, which confirms pages that show no error (an empty list, a 500), and are put back. Leads are noted where only a create form could explain a failure. At `--level dangerous` with `--oob`, SQL that looks up a host is stored and left, so a use the scan never sees (a nightly job) is reported when its lookup comes. Six databases (`test/labs/sqli`) | ❌ | ✅ | ❌ | ❌ | ❌ | – |
| NoSQL injection (MongoDB) | ✅ operators (JSON, and `name[$op]` for qs and PHP; login bypass) and `$where` JavaScript, validated on Express, Flask, and PHP (`test/labs/nosqli`) | ✅ | ❌ | ❌ | ❌ | ❌ | – |
| OS command injection | ✅ output, time-based, and out of band (`nslookup` after each separator, one host each, in POSIX shells and cmd.exe; `--oob`); the parameter as an array (`name[]`), past sanitizers written for strings; a host name's `-oProxyCommand` for clients that start rsh or ssh (PHP's `imap_open`, `test/labs/php-imap`) | ✅ | ✅ | ✅ | ✅ | 🟡 | – |
| Code injection (PHP, JavaScript, Python, Ruby, Perl) | ✅ each, named by an expression only that language computes; as the whole value and in string literals; eval parse errors; blind by constructs only that language parses, then (intrusive) a sleep no other language or SQL runs; validated on the real interpreters (`test/labs/code`); with `--oob`, a lookup in a form only each language parses, for code evaluated where nothing shows (`test/labs/oob`) | 🟡 PHP, ASP | ✅ each | 🟡 Python | ✅ | ❌ | – |
| Server-side template injection | ✅ 8 syntaxes; blind with `--oob`: each engine's way to a lookup (Jinja2, Mako, Tornado, Twig, Smarty, Nunjucks, EJS, Pug, ERB, FreeMarker, Velocity, Thymeleaf, Pebble, Razor), validated on the real engines (`test/labs/oob`) | ✅ | ✅ | ✅ 24 engines | ❌ | ❌ | – |
| Expression Language (EL, OGNL, SpEL) | ✅ SpEL, OGNL (and Struts `%{}`), Jakarta EL, MVEL, JEXL: evaluated, by parse exception, or by `Thread.sleep`, in values and in parameter names (Spring Data's property paths, `test/labs/spring-data-commons`) (`test/labs/el`) | ✅ | ✅ | 🟡 | ❌ | ❌ | – |
| XXE, in-band | ✅ including JSON switched to XML, parameters holding an XML document (Solr's `q`), and XOP includes in SOAP requests sent as MTOM (Apache CXF, `test/labs/apache-cxf`), validated on lxml, PHP, and the JDK (`test/labs/xml`, `test/labs/solr-xxe`) | ✅ | ✅ | ✅ | ✅ | ❌ | – |
| XXE, blind | ✅ error-based (a missing file named in the parser's error: PHP, the JDK), and out of band (a general entity and an external DTD naming the host; `--oob`, `test/labs/oob`) | ✅ | ✅ | ✅ | ✅ | ❌ | – |
| XML injection, XSLT, XInclude | ✅ all three (`test/labs/xml`) | ✅ XSLT | ✅ XML | ✅ XInclude | ❌ | ❌ | – |
| LDAP injection | ✅ filter errors, true and false conditions, and an RFC 4515 escape with a wildcard, from a value that finds an entry (found by `*` and letters when none is known); signed in, a wildcard in the account's name (`auth.ldap-login`); validated on six LDAP libraries, Moonraker, and Thunderdome (`test/labs/ldap`) | 🟡 alpha | ✅ | ❌ | ✅ | ❌ | – |
| XPath injection | ✅ error and condition (`count(/*)`), validated on lxml, PHP, and the JDK (`test/labs/xml`) | ✅ | ✅ | ❌ | ✅ | ❌ | – |
| Server-side includes | ✅ SSI by set and echo of its own variable (or the unknown-directive error text), and ESI by esi:remove, joining markers; never exec or include (ZAP sends exec); validated behind Apache httpd, nginx, and Varnish (`test/labs/ssi`) | ✅ | ✅ | ❌ | ❌ | 🟡 | – |
| CRLF injection | ✅ CR LF, LF, CR (a bare CR read from the raw header block), encoded twice, and characters cut to bytes, both orders (`test/labs/crlf-servers`: Node.js, Puma, Gunicorn) | ✅ | ✅ | ✅ | ✅ | ❌ | – |
| Email header injection | ✅ intrusive, with an inbox: a CRLF (and LF) and a `Cc:` naming an inbox address in the address, name, and subject fields of forms that send email, filled in the browser with fresh tokens; the email arriving with that Cc proves it (validated on PHP `mail()`, and WordPress with Contact Form 7) | ❌ | ✅ OAST | ❌ | ❌ | ❌ | – |
| Path traversal and file inclusion | ✅ including a file only shown to exist, or created, `php://filter`, `/WEB-INF/web.xml` on Java sites, an allow list cut at `?`, Apache mod_rewrite's `%3F` truncation, static directories' encoded climbs (Apache 2.4.49 and 2.4.50, aiohttp, uWSGI, Nexus, GlassFish, Spring on Jetty's truncated UTF-8, Nostromo's `.%0d.`, Rails 4.0's globbing routes), recognized products' own directories (Grafana's plugins, Flink's logs), and WEB-INF through disguised dot segments (Jetty); an empty Host header on virtual-host servers (mini_httpd) | ✅ | ✅ | ✅ | ✅ | 🟡 known paths | – |
| SQL statements in request parameters (a query the client sends) | ✅ passive: whole statements in the values the site's forms, links, and scripts send, matched strictly enough that English doesn't | ❌ | ✅ | ❌ | ❌ | ❌ | – |
| Remote file inclusion | ✅ a `data:` URL holding PHP that reverses a string, plain and base64, in inputs that hold a file or a path; reported when the result shows (not the code: file reading isn't inclusion); validated on PHP 8.3 (`test/labs/rfi`) | ✅ | 🟡 out-of-band resource load (a URL fetched and processed) | ✅ | ✅ | 🟡 | – |
| Unrestricted file upload | ✅ intrusive: uploads found where they're served, anonymous uploads, HTML and SVG served inline (unless a CSP runs no script), and server pages that run (PHP, JSP, ASP.NET, SSI), past type, magic-byte, blocklist, and last-extension filters; proved inert, by a comment-only page losing its comment; validated on three Apache PHP setups, Express, and Tomcat (`test/labs/upload`); image metadata kept; an image processor reading the file a PNG's profile chunk names (ImageMagick, `test/labs/imagemagick`); images that run a command in the processor (ImageTragick, Ghostscript's sandbox escapes, `test/labs/image-processors`), and, with `--oob`, processors that fetch the URLs an image names (ImageMagick's CVE-2016-3718); a name ending in a newline, given by a form field, that Apache runs as PHP; the EICAR file stored (opt-in) | 🟡 third-party, alpha | 🟡 informational | 🟡 detects forms | ✅ | 🟡 PUT | – |
| Insecure deserialization (serialized objects in requests) | ✅ Java, .NET, pickle, PHP, Ruby, node-serialize, typed JSON (Jackson, Json.NET, fastjson including the 1.2.47 bypass), XStream, YAML in cookies, parameters, and bodies, confirmed harmlessly (a changed string shown, a harmless call run, a named type looked up or created); Shiro rememberMe with published keys; ASP.NET ViewState and JSF state (`http.viewstate`); with `--oob`, XStream's CVE-2021-29505 chain (`test/labs/xstream`); validated on vulhub apps (`test/labs/deserialization`) | ✅ Java, JSF, ViewState | 🟡 serialized objects flagged, not confirmed; ViewState without a MAC | ❌ | ❌ | ❌ | – |
| Hostile uploads (zip slip, archive symlinks, decompression bombs, pixel floods, large files) | ✅ `--level dangerous` only, for test systems: each sent through the upload forms and judged by what the server kept or how it answered (`http.upload-abuse`) | ❌ | ❌ | ❌ | ❌ | ❌ | – |
| Regular expression denial of service (ReDoS) | ✅ intrusive: exponential backtracking in parameters that look validated (by name, or a formatted or quoted value), and the python-multipart, Rack (Content-Type, Accept-Encoding, Range), Rails (Accept, If-None-Match; X-Forwarded-Host at dangerous), Rack Forwarded, Python and Tornado Cookie, and Express header CVEs, by growth over lengths with a control, each response kept near a second (`test/labs/redos`) | ❌ | ❌ | 🟡 a few product CVEs tagged `dos`, excluded by default | ❌ | ❌ | – |
| HTTP parameter pollution | 🟡 client-side: input written into links and form actions unencoded, so an encoded `&` adds a parameter (`inject.hpp`) | 🟡 beta, informational | 🟡 client-side | ❌ | ❌ | ❌ | P3: server-side (a parameter added to the backend's own requests) |
| Server-side JSON injection | ✅ a value that closes its string and adds a member, found as a member of the JSON response (`inject.json`) | ❌ | 🟡 client-side (DOM) only | ❌ | ❌ | ❌ | – |
| CSV (formula) injection | ✅ intrusive: where a CSV export the crawl found shows a stored value, `=marker` stored and found at the start of a cell, unescaped (`inject.csv`) | ❌ | ❌ | 🟡 a `-dast` template, by callback only | ❌ | ❌ | – |
| Type confusion | ✅ query, form, and JSON parameters sent as arrays, reaching code that fails on them (PHP, Node.js, Python, Ruby errors) | ❌ | ❌ | ❌ | ❌ | ❌ | – |
| Mass assignment | 🟡 signed in, intrusive: a JSON update API on the scan's own record saving a field its page doesn't send, set to a marker and restored; a role raised at `--level dangerous` | ❌ | ❌ | ❌ | ❌ | ❌ | P3 M: form posts |
| Limits only the client has (business rules) | 🟡 intrusive: ranges, dates, choices, hidden prices, read-only fields, formats, and lengths set by a form's HTML or script (tried in the browser, its requests held) or by an API's description, sent just past the limit and reported only where the site shows the value stored or counted (`logic.client-limits`) | ❔ | ❔ | ❔ | ❔ | ❔ | P3 L: rules nothing on the page states, multi-step flows |
| Format string injection | ✅ a printf directive or a Python `str.format` field shown replaced, or a runtime's error about it (`inject.format`) | ✅ | ❌ | ❌ | ❌ | ❌ | – |
| Buffer overflow | ❌ | ✅ | ❌ | ❌ | ❌ | ❌ | – (low value for web apps) |
| AI and LLM prompt injection | ❌ | ❌ | ❌ | ✅ 4 templates | ❌ | ❌ | P3: watch this space |

## Out-of-band and SSRF

What doesn't come back in the response shows up as a callback (DNS, HTTP,
LDAP, or SMTP) to a server the scanner watches. Without one, SSRF is nearly
undetectable, and so are blind XXE, blind command injection, Log4Shell-style
bugs, and stored XSS that fires in an admin's browser. yawast has one now,
through Interactsh: each payload gets a host of its own, so a hit names its
input however late it comes, and a connection is reported certain where a
lookup alone is firm (`test/labs/oob`).

| Capability | yawast | ZAP | Burp | Nuclei | Wapiti | Nikto | Next |
|---|---|---|---|---|---|---|---|
| Callback server | ✅ Interactsh, public or self-hosted, off unless `--oob` is given | ✅ Interactsh, BOAST, self-hosted | ✅ Collaborator, public or private | ✅ Interactsh, public or self-hosted | ✅ own endpoint, self-hostable | ❌ | – |
| SSRF | ✅ in band: the target's own page (directly, through the loopback address on its port and common internal ones, past loopback filters), an outside page, `file:` URLs, a closed port's connection error; blind, out of band: a URL and the bare host (`test/labs/ssrf`) | ✅ | ✅ | ✅ | ✅ | ❌ | – |
| Cloud metadata reachable | ✅ the index of AWS IMDSv1, Alibaba, DigitalOcean, OpenStack, and Oracle metadata through inputs that hold a URL, an open proxy or tunnel, or Host routing (never credentials); AWS's address written five other ways past filters (`test/labs/ssrf`, `test/labs/open-proxy`) | ✅ | ❌ | ✅ through open proxies | ❌ | ❌ | – |
| Open proxy | ✅ absolute URLs and CONNECT tunnels answered with two outside pages on unrelated hosting (so a shared CDN edge doesn't count), metadata through it, and the callback host with `--oob` (`test/labs/open-proxy`: Squid, Apache, nginx) | ❌ | ❌ | ✅ | ❌ | ❌ | – |
| Blind injection through headers (User-Agent, Referer, X-Forwarded-For) | ✅ Log4Shell lookups in the headers applications log; SSRF callback hosts in Referer, the forwarding headers, and X-Wap-Profile (`test/labs/open-proxy`) | 🟡 | ✅ | ✅ | ❌ | ❌ | – |

Where callbacks go was the design question, since a public server sees
every lookup. It's settled as opt-in: nothing is sent out of band without
`--oob`, which names ProjectDiscovery's public servers (`public`) or the
user's own interactsh-server (with `--oob-token`, and `--oob-domain` when its
API is reached by another name). Payload hosts carry random IDs only, never
the target's name.

## XSS and client-side

| Class | yawast | ZAP | Burp | Nuclei | Wapiti | Nikto | Next |
|---|---|---|---|---|---|---|---|
| Reflected XSS | ✅ 8 contexts, confirmed by parsing; PATH_INFO after PHP and CGI scripts (`PHP_SELF`); a character-survival probe picks the payloads that can work (encoded quotes in handlers, backslash past escaped quotes), validated on PHP, Jinja2, and EJS escaping (`test/labs/escaping`); also in a form shown again because it was incomplete or its record exists already (`test/labs/dolibarr`) | ✅ | ✅ | ✅ | ✅ | 🟡 known paths | – |
| Stored XSS | ✅ intrusive: a character probe in every field of every form, query, and JSON body (sized to fit, retried shorter), found again on the crawled pages, the pages submissions lead to, and links new since the crawl, as each account the scan has (a customer's message only an administrator is shown), on pages a script draws, and once more at the end of the scan (after approval, or a job); previews confirmed, per-item pages followed; proved by the seed itself where it can be, else by inert payloads that leave the page working (never `</script>`); who sees it (anyone, or signed-in users); validated on WackoPicko (including the multi-step comment every scanner missed in "Why Johnny Can't Pentest"), DVWA at three levels, Gogs 0.12.8 (CVE-2022-31038), and MantisBT 2.15.0 (CVE-2018-14504) (`test/labs/stored-xss`); where a value shows as text, a Markdown and a BBCode link to a `javascript:` URL | ✅ | ✅ | ❌ | ✅ | ❌ | – |
| Stored XSS, blind | ✅ dangerous, with `--oob`: a script in every form, query, and JSON body, and in User-Agent, Referer, and X-Forwarded-For, names the page it ran on (page text, attributes, text areas, and strings of either quote); reported only when the script ran, not on a lookup or a fetch; edited records put back (`test/labs/oob`, with a staff browser) | ✅ beta, with the OAST add-on | ✅ Collaborator, reported after the scan too | ❌ | ❌ | ❌ | – |
| DOM XSS | ✅ static taint and browser | ✅ browser | ✅ static and dynamic | ✅ headless | ❌ | ❌ | – |
| DOM open redirect | ✅ | 🟡 PTK add-on | ✅ | ❌ | ❌ | ❌ | – |
| Other DOM sinks (cookie, storage, postMessage, WebSocket URL, document.domain) | ✅ static leads, confirmed in the browser (opt-in); unchecked web messages as a source | 🟡 PTK add-on | ✅ 16 families | 🟡 wildcard postMessage | ❌ | ❌ | – |
| DOM clobbering gadgets | 🟡 tentative, by static analysis: a global read with a fallback reaching a sink, which an element with that id or name would supply | ❌ | 🟡 DOM Invader, by hand | ❌ | ❌ | ❌ | – |
| Cross-site script inclusion (XSSI) | ✅ signed in: a script of the site's that names the account with the session and not without it (`auth.xssi`) | 🟡 JSONP only (PTK, beta) | ❌ | ❌ | ❌ | ❌ | – |
| Client-side template injection (AngularJS) | ✅ AngularJS and Vue, confirmed in the browser | 🟡 PTK add-on | ✅ | ✅ | ❌ | ❌ | – |
| Client-side prototype pollution | ✅ in the browser: four key forms, query and fragment | 🟡 PTK add-on | ✅ | 🟡 headless | ❌ | ❌ | – |
| Server-side prototype pollution | ✅ `--level dangerous`: `__proto__` in JSON bodies, paths for a setter by path (strings, arrays of arrays, and JSON Pointers: dot-prop, set-value, object-path, dset, lodash's set, mpath, property-expr, convict, undefsafe, jsonpointer, json-pointer), dotted keys (flat, dot-object), JSON Patch (fast-json-patch), and nested multipart field names (express-fileupload), seen through the cors middleware's `exposedHeaders` (any Express) or `json spaces` (Express to 4.17), and put back (`test/labs/prototype-pollution-server`) | ❌ | 🟡 a BCheck example, not an issue type | ❌ (its templates are client-side) | ❌ | ❌ | – |
| Vulnerable JavaScript libraries | ✅ Retire.js | ✅ Retire.js | ✅ | 🟡 | ✅ through Wappalyzer | ❌ | – |
| Scripts from known-malicious domains (polyfill.io) | ❌ | ✅ | ❌ | ❌ | ❌ | ❌ | P3 S |
| Missing subresource integrity | ✅ | ✅ | 🟡 cross-domain include | ✅ | ❌ | ❌ | – |
| Source maps published | ✅ and their source searched for secrets | 🟡 PTK add-on | ❌ | ✅ | ❌ | ❌ | – |
| Secrets in scripts and pages | ✅ masked | 🟡 scripts, alpha | 🟡 private keys | ✅ 218 token templates | ❌ | ❌ | – |
| Obsolete plug-ins embedded (Flash, Silverlight, Java applets, ActiveX) | ✅ | ❌ policy files only | ❌ policy files only | ❌ policy files only | ❌ | ❌ | – |
| Reverse tabnabbing | ❌ | ✅ | ❌ | ❌ | ❌ | ❌ | P3 S |
| Cross-site WebSocket hijacking | ✅ sockets the pages open in the browser, in scripts (socket.io, SignalR, ActionCable, Phoenix, SockJS, STOMP, GraphQL clients), and at usual paths; random, `null`, look-alike, subdomain, and `http://` origins; accepted only when the conversation matches the site's own (a 101 followed by a close or an error isn't), and hijacking only when the answer depends on the cookies, with their SameSite setting the severity; validated on seven frameworks (`test/labs/websocket`) | 🟡 script, alpha: one random origin, and a 101 is enough | ❌ | 🟡 one product's CVE | ❌ | ❌ | – |
| CSS injection, link and form-action hijacking | ✅ style attributes and elements, imported style sheets, links, frames, form actions (high with a password field), and `<base>` (XSS when the page loads a relative script), also behind an http(s)-only check; validated on Jinja2, EJS, PHP, and Go's html/template (`test/labs/ui-injection`) | ❌ | ✅ | ❌ | ❌ | ❌ | – |

## Authentication and session findings

| Issue | yawast | ZAP | Burp | Nuclei | Wapiti | Nikto | Next |
|---|---|---|---|---|---|---|---|
| User enumeration (responses, timing) | ✅ login and reset forms; the sign-up form ([below](#accounts-end-to-end)) | 🟡 beta, responses | ❌ | ❌ | ❌ | 🟡 Apache `~user` | – |
| Password sent over HTTP | ✅ | ✅ | ✅ | ❌ | ✅ | ❌ | – |
| Password in a URL or sent with GET | ✅ GET forms, links, and the URL signing in led to | ✅ | ✅ | ❌ | ❌ | ❌ | – |
| Session ID in the URL | ✅ session cookie values, `;jsessionid=`, `PHPSESSID=`, ASP.NET cookieless | ✅ | ✅ | ❌ | ❌ | ❌ | – |
| Session fixation | ✅ | ✅ beta | ❌ | ❌ | ❌ | ❌ | – |
| Session still valid after sign-out | ✅ clicks the app's own sign-out control | ❌ | ❌ | ❌ | ❌ | ❌ | – |
| Session still valid after inactivity | ✅ opt-in (`--enable auth.idle-timeout`): a session of its own left unused for `--idle-timeout` (15 minutes), then tried (`test/labs/idle-timeout`) | ❌ | ❌ | ❌ | ❌ | ❌ | – |
| Missing CSRF tokens | ✅ | ✅ | ✅ | ❌ | ✅ | ❌ | – |
| CSRF tokens not validated | ✅ form fields and header tokens (altered, removed, and replayed as a cross-site form would), real framework middleware in `test/labs/csrf`; cookie-authenticated JSON APIs that take the JSON as `text/plain` (FastAPI's CVE-2021-32677) | ✅ beta | ❌ | ❌ | ✅ weak tokens | ❌ | – |
| JWT: unsigned, weak secret | ✅ passive: yawast's defaults, then wallarm/jwt-secrets' 100,000 | 🟡 alpha | ✅ | ❌ | ❌ | ❌ | – |
| JWT: expired token accepted | ✅ the site's own token sent again two minutes after its `exp` (when that comes within minutes), compared with its response before; or a copy with `exp` past, signed with a common secret | ❌ (the JWT add-on's expiry test is a stub) | ❌ | ❌ | ❌ | ❌ | – |
| Flask session signed with a known key | ✅ passive, from the cookie's signature: Apache Superset's defaults and documented keys (CVE-2023-27524), Flask's tutorial keys, placeholders (`test/labs/superset`) | ❌ | ❌ | 🟡 Superset's default key, by template | ❌ | ❌ | – |
| Other framework secrets known to be used (Express, Laravel `APP_KEY`, Rails `secret_key_base`, ASP.NET `machineKey`, Symfony `APP_SECRET`) | ✅ passive for cookies and ViewState (verified offline against yawast's own lists, each key from documentation or a product's example configuration); Symfony by a signed fragment naming a missing controller (`test/labs/known-secrets`, `test/labs/symfony`) | ❌ | 🟡 ViewState keys by extension (Blacklist3r and badsecrets) | 🟡 a few templates (Symfony, Laravel) | ❌ | ❌ | P3: more keys as sources are found |
| JWT: signature not verified, `alg: none` accepted, injected `jwk`/`jku`/`x5u` | ✅ wrong signature, `none`, embedded `jwk`, `kid` path traversal; with `--oob`, `jku` and `x5u` naming the callback host, reported when the server fetches them (`test/labs/oob`: PyJWT's `PyJWKClient` given the token's `jku`) | 🟡 alpha | ✅ | ❌ | ❌ | ❌ | – |
| Predictable session and anti-forgery tokens | ✅ twenty of each session or token cookie (from new visits, and at intrusive from forms with nothing to fill in), and of forms' hidden CSRF tokens: counters, the time, a hash of either, or under 64 bits; session tokens under 128 bits too (`auth.session-tokens`) | 🟡 Token Generation and Analysis (beta add-on), run by hand | 🟡 Sequencer, run by hand | ❌ | 🟡 CSRF tokens' entropy (`mod_csrf`, off by default) | ❌ | – |
| Default credentials | ✅ intrusive: a product's documented default where the sign-in page names one (Grafana, Zabbix, GLPI, SonarQube, and others), then five generic pairs, one guess per account within the lockout budget, the session signed out; Tomcat Manager; databases with the port scan (below) | ❌ | 🟡 Intruder, by hand | ✅ 363 product templates; none generic | 🟡 `brute_login_form`, off by default | 🟡 HTTP Basic and Digest realms (~171), not forms | P3: more products' documented defaults |
| Password returned in a later response | ✅ passive, signed in: the sign-in password in any page, field, or API response, as is or escaped; never shown in the evidence | ❌ | ✅ | ❌ | ❌ | ❌ | – |
| Password autocomplete | ❌ | ❌ | ✅ | ❌ | ❌ | ❌ | – (browsers ignore it) |
| OAuth redirect URI validation | ✅ the provider asked for the client's code at another host, the host as a prefix, userinfo, a subdomain, another port, an extra path, path traversal, and plain HTTP; certain when it redirects there (`test/labs/oauth`, Keycloak) | ❌ manual, through the proxy | 🟡 OAUTHScan extension | 🟡 product CVEs (Keycloak) | ❌ | ❌ | – |
| OAuth flow weaknesses (state, PKCE, implicit flow, password grant, open client registration) | ✅ the flows found from the site's sign-in (links, redirects, sign-in forms) and the provider's metadata; plain PKCE, the implicit flow, and the password grant tried with the client seen | ❌ | 🟡 OAUTHScan extension | ❌ | ❌ | ❌ | – |
| OAuth flows end to end (code reuse, state not checked, code injection, PKCE not enforced) | ✅ intrusive, with an account signing in through the provider: the callback held in the browser and sent twice, with another state, into another browser's sign-in; codes exchanged without the verifier and twice for public clients | ❌ | 🟡 OAUTHScan extension (code replay) | ❌ | ❌ | ❌ | – |
| SAML sign-in (signature not verified, key from KeyInfo trusted, signature wrapping, NameID cut at a comment, replay) | ✅ intrusive, with an account signing in through the identity provider: the response held in the browser and forged, each forgery from a sign-in of its own, judged by the identity it signs in as (`test/labs/saml`: python3-saml as the correct reference) | 🟡 SAML Support add-on (alpha), by hand | 🟡 SAML Raider extension, by hand | ❌ | ❌ | ❌ | P3 M: wrapping a signed Response (XSW1, XSW2), encrypted assertions |
| Password change without the current password | ✅ passive: a new password and its confirmation with no current one, from the forms seen; registration, reset, invitation, and forced-update flows left out; checked against WordPress, Joomla, Gitea, Django allauth, Devise, Moodle, and Keycloak pages; an email change on the account's settings with no password asked, too | ❌ | ❌ | ❌ | ❌ | ❌ | – |
| Password field that shows the password | ✅ a text input the page marks as a password (by `autocomplete` or name) | ❌ | ❌ | ❌ | ❌ | ❌ | – |
| Password rules against NIST SP 800-63B-4 (composition, length, characters, paste, security questions) | ✅ in the browser, on registration and password change forms: passwords tried in the page with every request but GETs held, and registrations sent to the server spoiled so no account is made (intrusive); validated on Gitea, Keycloak, Django allauth, Devise, Joomla, and Moodle (`test/labs/password-policy`) | ❌ | ❌ | ❌ | ❌ | ❌ | – |

## Accounts, end to end

With `register:` and an inbox, yawast makes accounts of its own (signing up,
or invited by an account you give, where nobody can sign up) and takes
them through what a user does, intrusive and on those accounts alone: an
account it was given is never reset, changed, or deleted. None of the other
tools does any of it; each row was checked against their documentation and
source (2026-12-15).

| Issue | yawast | ZAP | Burp | Nuclei | Wapiti | Nikto | Next |
|---|---|---|---|---|---|---|---|
| Activation (weak or reusable links and codes, emailed passwords) | ✅ every registration's link or code for counters, times, hashes, and short tokens; a link opened again in a new browser; a password the site made and emailed, for strength and reuse; the sign-up password emailed back | ❌ | ❌ | ❌ | ❌ | ❌ | – |
| Password reset, and the notice after it | ✅ see [HTTP and infrastructure](#http-and-infrastructure); also the email telling the account its password changed, waited for | ❌ | 🟡 by hand (Collaborator) | ❌ | ❌ | ❌ | – |
| Two-factor through reset, and short codes | ✅ a reset through the emailed link that signs in without the code, or turns the second factor off; emailed sign-in codes and recovery codes under 20 bits | ❌ | ❌ | ❌ | ❌ | ❌ | – |
| Password change (common passwords, other sessions kept) | ✅ the password changed on the settings page to a common breached one that fits its rules, then to a strong one; another session still signed in, with no offer to end it (validated on Gitea, BookStack, Redmine, Joomla, OpenProject) | ❌ | ❌ | ❌ | ❌ | ❌ | – |
| Email change without notice | ✅ the address changed to another the inbox reads, and no email to the old one | ❌ | ❌ | ❌ | ❌ | ❌ | – |
| The account's session list (missing, ending a session doesn't, no re-authentication) | ✅ the list looked for in the signed-in crawl (tentative when missing); the other sessions ended from it, one row at a time, never with a control that ends them all (validated on OpenProject) | ❌ | ❌ | ❌ | ❌ | ❌ | – |
| Self-service deletion leaving sessions | ✅ the account deleted from its settings (confirming as asked: the password, a phrase, an emailed link), and another session checked | ❌ | ❌ | ❌ | ❌ | ❌ | – |
| An administrator's actions | ✅ with an account given `role: admin`: the registered user found in the site's administration, its sessions ended, then disabled or deleted, with a session from before checked; whether the administrator can choose the user's password. Nothing pressed on a page that isn't that user's (validated on Gitea, Redmine, BookStack, WordPress, Joomla, Mattermost, Wiki.js, Nextcloud, OpenProject, Flarum) | ❌ | ❌ | ❌ | ❌ | ❌ | – |
| Security features missing (second factor, session list, OAuth grant revocation) | 🟡 tentative, from the signed-in crawl and the usual account pages | ❌ | ❌ | ❌ | ❌ | ❌ | – |
| Password compared exactly | ✅ the scan's account signing in with its password's case swapped, or a character added | ❌ | ❌ | ❌ | ❌ | ❌ | – |
| Lockout beaten by attempts sent at once (race condition) | ✅ a wrong-password sign-in held in the browser and sent 20 times together: more than 10 checked before the lock, or a burst that doesn't lock where one at a time does (`test/labs/auth-abuse`) | ❌ | 🟡 by hand (Repeater groups, Turbo Intruder) | ❌ | ❌ | ❌ | – |
| Lockout lifted by `X-Forwarded-For` | ✅ the locked account signed in with a made-up client address in ten client-address headers, the one that worked named, and still locked without it | ❌ | 🟡 by hand | ❌ | ❌ | ❌ | – |
| Reset link used more than once at the same time | ✅ a fresh link's new-password submission sent five times together, and once after | ❌ | 🟡 by hand (Repeater groups) | ❌ | ❌ | ❌ | – |
| No limit on reset emails | ✅ ten asked for in a row, unless the site already limited them, and counted in the inbox | ❌ | ❌ | ❌ | ❌ | ❌ | – |
| Enumeration through sign-up | ✅ the sign-up form filled with a registered account's address, saying it's taken | ❌ | ❌ | ❌ | ❌ | ❌ | – |
| Account usable before its address is confirmed | ✅ a new account signed in before its emailed link is followed | ❌ | ❌ | ❌ | ❌ | ❌ | – |
| Open redirect after sign-in (`next=`, `returnUrl=`) | ✅ signed in with each of the page's own names and common ones, to a path on the site, then to a made-up host three ways (`test/labs/auth-abuse`) | 🟡 its open redirect rule, only where a signed-in scan's sign-in page sends signed-in visitors on at once | 🟡 by hand | ❌ | ❌ | ❌ | – |
| Address change taking effect before the new address is confirmed | ✅ signed in with the new address before following the link sent to it | ❌ | ❌ | ❌ | ❌ | ❌ | – |
| Second account for an address in another case | ✅ sign-up with a registered address in the other case, taken as a new account | ❌ | ❌ | ❌ | ❌ | ❌ | – |
| Markup in sign-up fields sent unescaped in the site's email | ✅ `<s>` in the name, found as typed in the confirmation email's HTML | ❌ | ❌ | ❌ | ❌ | ❌ | – |
| Authenticator and recovery codes used by several sessions at once | ✅ four sessions held at the prompt, one code sent together | ❌ | 🟡 by hand (Repeater groups) | ❌ | ❌ | ❌ | – |
| No limit on wrong emailed sign-in codes | ✅ thirty wrong codes at one prompt, then the emailed one | ❌ | 🟡 Intruder, by hand | ❌ | ❌ | ❌ | – |

## Access control

The top OWASP category, and the weakest for every scanner: deciding whether a
response *should* have been allowed needs to know who's asking.

| Issue | yawast | ZAP | Burp | Nuclei | Wapiti | Nikto | Next |
|---|---|---|---|---|---|---|---|
| Signed-in pages that work without the session | ✅ every page the signed-in crawl reached, fetched without credentials; reported where most pages beside it refuse such a visitor, or it shows the account | 🟡 alpha add-on, run by hand | 🟡 informational | ❌ | ❌ | ❌ | – |
| One user's pages reachable by another (IDOR, and features of another role) | ✅ with `--login-user2`: links the site shows one account and not the other, served the same to the other (names and role menus aside), and those ids in the API's operations on the same kind of record; DVWA's authorization bypass found at low, not at high; Kimai's CVE-2026-28685 (an invoice API checking less than its pages) found on 2.50.0, not 2.51.0 (`test/labs/kimai`) | 🟡 alpha add-on | 🟡 | ❌ | ❌ | ❌ | – |
| Redirects that carry the page they guard (execution after redirect) | ✅ passive: a redirect whose body is a page (text, forms, links), firm when it goes to sign in | ✅ big redirects (a body larger than the Location needs) | ✅ long redirection response | ❌ | ✅ a link elsewhere or a form in the body | ❌ | – |
| 403 bypass (path tricks, `X-Original-URL`, methods) | ✅ pages refused with 401, 403 or a redirect to sign in; a public path in the Host header (Starlette before 1.0.1, CVE-2026-48710: `test/labs/starlette-badhost`); HEAD past a constraint naming GET and POST (JBoss EAP's JMX console, CVE-2010-0738: `test/labs/jboss-verb`); path variants (trailing slash, `..;/`, `%2e`, case of the last or the first segment, a leading `/.` or `/x/..;`), on pages and on the API requests a rendered page's script was refused, after an open directory and `../` (TeamCity's `/res/../`), rewrite headers, loopback client addresses; confirmed against the same trick on a path that doesn't exist; no method tricks (they'd write) | ✅ beta | 🟡 URL override | ✅ | ✅ htaccess | ❌ | – |
| Spoofable client IP (`X-Forwarded-For`) | ✅ a made-up address in each such header, shown back by a page (header dumps left out) | ❌ | ✅ | ✅ | ❌ | ❌ | – |

## Security headers

| Issue | yawast | ZAP | Burp | Nuclei | Wapiti | Nikto | Next |
|---|---|---|---|---|---|---|---|
| CSP missing | ✅ | ✅ | 🟡 | ✅ | ✅ | ✅ | – |
| CSP weaknesses | ✅ 11 rules, with known bypass hosts and nonce checks | ✅ 14 | ✅ 7 | ✅ 2, plus 192 bypass gadgets | ✅ | ❌ | – |
| HSTS missing or weak | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | – |
| HSTS preload status | 🟡 opt-in (`http.hsts.preload`) | ❌ | ❌ | ❌ | ❌ | ❌ | – |
| Clickjacking (X-Frame-Options or frame-ancestors) | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | – |
| X-Content-Type-Options | ✅ | ✅ | ❌ | ✅ | ✅ | ✅ | – |
| Referrer-Policy, Permissions-Policy | ✅ | ✅ | ❌ | ✅ | ✅ | ✅ | – |
| Cross-origin isolation (COOP, COEP, CORP) | ✅ missing COOP or CORP (informational), and unrecognized values | ✅ beta | ❌ | ✅ | ❌ | ❌ | – |
| Content-Type and charset | ✅ | ✅ | ✅ | ✅ | ❌ | ❌ | – |
| Conflicting duplicate headers | ✅ | 🟡 XFO, HSTS | ✅ content type | ❌ | ❌ | ❌ | – |
| Cacheable sensitive responses | ✅ cookies on cacheable responses, and signed-in pages showing the account that shared caches may store | ✅ | ✅ | ❌ | ❌ | ❌ | – |
| Deprecated X-XSS-Protection | ✅ | ✅ | ✅ | ✅ | ✅ | ❌ | – |

## Cookies

| Issue | yawast | ZAP | Burp | Nuclei | Wapiti | Nikto | Next |
|---|---|---|---|---|---|---|---|
| Secure, HttpOnly | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | – |
| SameSite (missing, None, None without Secure) | ✅ | ✅ | ❌ | ✅ | ❌ | ❌ | – |
| `__Host-` and `__Secure-` prefixes | ✅ session cookies each, and every other cookie listed once (informational), with the prefix each can take | ❌ | ❌ | ❌ | ❌ | ❌ | – |
| Cookies encrypted in ECB mode | ✅ a value decoding to whole 16-byte blocks with a random-looking block repeated | ❌ | ❌ | ❌ | ❌ | ❌ | – |
| Scoped to the parent domain | ✅ | ✅ | ✅ | ❌ | ❌ | ❌ | – |
| Internal address in load balancer cookies | ✅ F5 BIG-IP, Citrix NetScaler (the virtual server's name too) | 🟡 script, alpha | ❌ | ✅ | ❌ | ✅ BIG-IP, NetScaler | – |
| Duplicate cookies | ✅ | ❌ | ✅ | ❌ | ❌ | ❌ | – |
| Password stored in a cookie | ✅ by name, or the sign-in password (plain, URL or Base64 encoded) | ❌ | ✅ | ❌ | ❌ | ❌ | – |
| Cookie values reflected or injectable | ✅ cookies as injection points, wherever a page reads them (the site's own, and form fields tried as cookies), for every injection check; request input written into Set-Cookie, with attributes (a semicolon unencoded) or the value alone (`test/labs/cookie-injection`: PHP, Flask, Express) | ✅ cookie poisoning | ❌ | ✅ | ❌ | ❌ | – |

## CORS and cross-domain

| Issue | yawast | ZAP | Burp | Nuclei | Wapiti | Nikto | Next |
|---|---|---|---|---|---|---|---|
| Any origin reflected with credentials | ✅ including `null`, and origins reflected only to a request with a cookie (a credentialed `*` asked again with one: Starlette and FastAPI with any origin allowed) | ✅ | ✅ | ✅ | ❌ | ❌ | – |
| Wildcard origin | ✅ | ✅ | ✅ | ✅ | ❌ | ❌ | – |
| All subdomains, or `http://` origins, trusted | ✅ | 🟡 | ✅ | 🟡 | ❌ | ❌ | – |
| Private network access allowed to any origin (`Access-Control-Allow-Private-Network`) | ✅ a preflight from a made-up origin (Flask-CORS's CVE-2024-6221, `test/labs/flask-cors`) | ❔ | ❔ | ❔ | ❌ | ❌ | – |
| Look-alike origins (prefix, suffix, unanchored subdomain patterns) | ✅ prefix, suffix, unanchored subdomains, the site's name followed by characters browsers accept in host names (`_`, and Safari's `` ` `` and others), and unescaped dots, the last two only where a page allows the site's own origin; validated on Express `cors`, Flask-CORS, nginx | 🟡 prefix and a backtick, not suffix | ❌ | ✅ prefix, suffix, and characters browsers allow in names | ❌ | ❌ | – |
| JSONP endpoints | ✅ from URLs in pages and scripts, and a callback tried on JSON endpoints; one that writes back any callback is reported with the CSP trusting `'self'` it defeats (`http.jsonp`) | ❌ | ❌ | 🟡 known third-party endpoints, as CSP bypass gadgets | ❌ | ❌ | – |
| Flash and Silverlight policies | ✅ | ✅ | ✅ | ✅ | ❌ | ✅ | – |
| Cross-domain Referer leakage | ✅ only where the referrer policy sends the full URL | ✅ | ✅ | ❌ | ❌ | ❌ | – |

## HTTP and infrastructure

| Issue | yawast | ZAP | Burp | Nuclei | Wapiti | Nikto | Next |
|---|---|---|---|---|---|---|---|
| Overlapping byte ranges answered in full (amplification) | ✅ a small static file asked for twenty times in one Range header (Rack's CVE-2024-26141, Apache's CVE-2011-3192; `test/labs/rack-range`) | ❔ | ❔ | ❔ | ❌ | ❔ | – |
| HTTPS missing, or HTTP not redirected | ✅ | ✅ | ✅ | ✅ | ✅ | ❌ | – |
| Mixed content, forms posting to HTTP | ✅ | ✅ | ✅ | ✅ | ❌ | ❌ | – |
| TRACE, WebDAV, risky methods advertised | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | – |
| PUT and DELETE actually work | ✅ intrusive: a random file PUT, served back, and deleted, in up to 20 directories (`test/labs/put`) | ✅ | ✅ | ✅ | ✅ | ✅ | – |
| Host header injection | ✅ | ❌ | 🟡 | ✅ | ❌ | ❌ | – |
| Routing-based SSRF (Host header) | ✅ the front end answering for other hosts (two outside pages, the metadata service) or connecting to the callback host (`test/labs/open-proxy`: nginx `proxy_pass http://$host`) | ❌ | ✅ | 🟡 | ❌ | ❌ | – |
| Password reset poisoning, reset link to another address, reusable and unrevoked tokens | ✅ intrusive, with an inbox: the reset email read for forged `Host` and forwarding headers, and for the field twice, an array, or a list; token patterns, `http://` links, tokens sent to other sites; for registered accounts, older and used links tried, sessions checked, and the notice waited for after a reset (validated on Gitea, BookStack, Redmine, WordPress, Joomla, Keycloak, Mattermost, Wiki.js, Flarum) | ❌ | 🟡 manual (Collaborator) | ❌ | ❌ | ❌ | – |
| Web cache poisoning | ✅ | ❌ | ✅ | ✅ | ❌ | ❌ | – |
| BREACH (compressed secrets beside reflected input) | ✅ HTTPS pages compressed with gzip or deflate that hold an anti-forgery token and echo a query parameter in the same body; compression alone isn't reported (`test/labs/breach`) | ❌ | ❌ | ❌ | ❌ | ❌ | – |
| Web cache deception | ✅ path mapping, raw and encoded delimiters, normalization by the application and by the cache, and fixed names (`robots.txt`, Rails formats, only where the cache keys on the query); the personal page found with the browser's cookies, then served without any; a random name in every cache key; validated on nginx and Varnish in front of Spring, PHP, Rails, and Flask (`test/labs/cache-deception`) | 🟡 alpha: path mapping only, under a fixed name (`/page/test.css`) | 🟡 its own issue type, by path mapping (the BApp extension does more, by hand) | ❌ | ❌ | ❌ | – |
| HTTP request smuggling (CL.TE, TE.CL) | ✅ intrusive, timing only (nothing left on a shared connection): CL.TE, then TE.CL only after CL.TE answers in time, with 16 forms of Transfer-Encoding; slow three times, each after the site recovers and a control answers; at `dangerous`, CL.0 through HAProxy's header name overflow (CVE-2021-40346: a smuggled GET answered to the next request, against a control); validated on HAProxy (CVE-2019-18277 and CVE-2021-40346 found; fixed releases, 3.0, and nginx clean) in `test/labs/smuggling` | ❌ | ✅ | 🟡 2 templates that leave a request on the shared connection, matched on one lab's error message | ❌ | ❌ | – |
| Client-side desync, hidden HTTP/2 | ✅ pause-based desync by the server's answer to a body that never comes (sending nothing else); client-side and pause-based confirmed by a request in the body at `--level dangerous`; HTTP/2 offered, hidden behind ALPN, or h2c; validated on Apache httpd (CVE-2022-22720), Varnish (CVE-2022-23959), nginx, and Envoy (`test/labs/desync`) | ❌ | ✅ | ❌ | ❌ | ❌ | – |
| HTTP/2 downgrade smuggling | ✅ at `--level dangerous` only: H2.TE (`transfer-encoding: chunked`) and H2.CL (a `content-length` the body doesn't match) over HTTP/2, answered late three times, then a request left behind and seen; H2.CL validated on Varnish 6.6.0 (CVE-2021-36740) against 6.6.1 (`test/labs/h2-smuggling`) | ❌ | ✅ | ❌ (HTTP/1.1 only) | ❌ | ❌ | – |
| HTTP/2 header fields RFC 9113 forbids | ✅ connection-specific fields, and a line break in a value, sent raw and answered as a plain request | ❌ | 🟡 through its HTTP/2 smuggling probes | ❌ | ❌ | ❌ | – |
| Httpoxy, Shellshock, Optionsbleed | ✅ httpoxy, out of band (`test/labs/open-proxy`: PHP-FPM with Guzzle 6.2.0); Shellshock in CGI scripts, CVE-2014-6271 and CVE-2014-6278, by a shell's arithmetic and out of band; CGI programs whose environment takes the request's parameters (`?LD_DEBUG=help` answering the loader's help: GoAhead's CVE-2017-17562, `test/labs/goahead-cgi`); Optionsbleed, certain, firm, or tentative, leaked bytes never kept (`test/labs/cgi`: bash 4.3 built from GNU's release, httpd 2.4.27 under traffic) | ✅ httpoxy, Shellshock | ❌ | ✅ | ✅ Shellshock | ✅ Shellshock, Optionsbleed | – |
| WebSockets over `ws://` on HTTPS sites | ✅ certain when the socket opens over plain `ws://`; tentative when only the code names one | 🟡 PTK, beta | ❌ | ❌ | ❌ | ❌ | – |
| WebSockets that take a made-up credential, or none | ✅ the page's own socket conversation (recorded in the browser) replayed with its token emptied and made up (`test/labs/websocket-auth`) | ❌ | 🟡 by hand (Repeater) | ❌ | ❌ | ❌ | – |
| WebSockets still taking the session after sign-out | ✅ the site's sockets opened again with the signed-out session | ❌ | ❌ | ❌ | ❌ | ❌ | – |
| Credentials in WebSocket URLs, secrets in socket messages | ✅ masked tokens in socket URLs; secret fields in what servers send | ❌ | ❌ | ❌ | ❌ | ❌ | – |
| Leaving the site without a warning | ✅ the site's own links that lead off-site through it, opened once each, sending the browser away at once | ❌ (open redirects only) | ❌ | ❌ | ❌ | ❌ | – |
| Databases open to anyone (opt-in port scan) | ✅ Redis, Memcached, Elasticsearch, CouchDB without credentials; MySQL root with an empty password; PostgreSQL without a password or with `postgres`; only a version or status read (validated on Redis 7, Memcached 1.6, MySQL 8.4, PostgreSQL 16) | ❌ | ❌ | ✅ network and JavaScript templates, given host:port targets (MongoDB too) | ❌ | ❌ | P3 S: MongoDB |
| Internal IP to requests without Host | ✅ | ❌ | ❌ | 🟡 | ❌ | ✅ | – |
| Server clock out of step | ✅ three responses' `Date` headers (a cached copy's `Age` allowed for) minutes from the scanning machine's clock (`test/labs/clock`) | ❌ | ❌ | ❌ | ❌ | ❌ | – |
| WAF detection | ✅ | ❌ | ❌ | ✅ | ❌ | ❌ | – |
| security.txt | ✅ missing, expired, invalid | ❌ | ❌ | 🟡 detected | ❌ | ❌ | – |

## Information disclosure

| Issue | yawast | ZAP | Burp | Nuclei | Wapiti | Nikto | Next |
|---|---|---|---|---|---|---|---|
| Detailed errors and stack traces | ✅ Burp's error-message rules | ✅ | ❌ | ✅ | ✅ | ✅ | – |
| Server, framework, and proxy versions in headers | ✅ 7 headers | ✅ | ❌ | ✅ | ❌ | ✅ | – |
| Version on error pages | ✅ | ✅ | ❌ | ✅ | ❌ | ✅ | – |
| Private IP addresses | ✅ | ✅ | ✅ | ✅ | ❌ | ✅ | – |
| Full filesystem paths | 🟡 in error messages | 🟡 alpha | ❌ | ❌ | ✅ | ❌ | P3 S |
| Credentials, keys, connection strings | ✅ masked | 🟡 | ✅ | ✅ | ❌ | 🟡 | – |
| Personal data (card numbers, SSNs, emails) | 🟡 card numbers: 15 or 16 digits that pass the Luhn check and start as a real card does, providers' test numbers and placeholders left out, masked in the evidence | ✅ | ✅ | ✅ | ❌ | ❌ | P3 S: SSNs, emails; informational |
| Suspicious comments in HTML | ❌ | ✅ | ❌ | ❌ | ❌ | ❌ | – (noisy) |
| Hashes, Base64, timestamps | ❌ | ✅ | ✅ Base64 | ❌ | ❌ | ❌ | – (noisy) |
| Sensitive data in URLs or Referer | ✅ tokens, keys, JWTs, emails, card numbers; where the page sends its URL to other sites | ✅ | ✅ | ❌ | ❌ | ❌ | – |
| Sensitive data sent to third parties (analytics, session replay, error reporting, ad pixels) | ✅ in the browser: made-up personal, financial, and health data typed into fields by their meaning, and the scan's own password, session, and URL and storage tokens, found in every request the page sends once the cookie banner is accepted (beacons, pixels, WebSockets; decoded from JSON, base64, gzip, zlib, lz-string), by vendor; requests carrying the scan's own secrets are held in the browser; validated on PostHog, Sentry, Segment, Mixpanel, Datadog RUM, rrweb, and GA4 (`test/labs/privacy`) | ❌ | ❌ | ❌ | ❌ | ❌ | – |
| ViewState without MAC, JSF ViewState | ✅ ASP.NET `__VIEWSTATE` parsed for a MAC (Microsoft's format, and Mono's); JSF client-side state that is a plain Java serialized object (`test/labs/viewstate`) | ✅ | ✅ | ❌ | ❌ | ❌ | – |
| Debug headers (X-Debug-Token, ChromeLogger) | ✅ ChromeLogger and FirePHP logs in headers (FirePHP asked for), decoded; Symfony's profiler, Clockwork, PHP DebugBar, MiniProfiler, and Django Debug Toolbar, and whether their stored request records can be read by the ID a response gives (`test/labs/debug-tools`: each on its real framework) | ✅ | ❌ | ✅ | ❌ | ❌ | – |
| Compliance framing (PCI DSS, OWASP ASVS, NIST SP 800-53, OWASP Top 10, CWE Top 25, OWASP API Top 10) | ✅ `--compliance pci-dss`: findings grouped by the PCI DSS v4.0.1 requirements they may violate, with tested, not tested, and not testable ones; payment page scripts and policy (6.4.3, 11.6.1), lockout (8.3.4), password length (8.3.6), card codes in URLs (3.3.1), exposed services (1.4.2, 2.2.7), default accounts (2.2.2). `--compliance asvs`: the 345 requirements of OWASP ASVS 5.0, each with its level (`dev-docs/asvs.md`). `--compliance nist-800-53`: the controls a scan can speak to (`dev-docs/nist-800-53.md`). `--compliance owasp-top10` (2025; `owasp-top10-2021` too), `cwe-top25`, `owasp-api`: by the CWEs the rules carry, and by family (`dev-docs/cwe-schemes.md`). Rules carry each scheme's requirements (SARIF tags too) | 🟡 OWASP Top 10 and WSTG tags | 🟡 Burp Suite DAST only: OWASP Top 10:2025 and PCI DSS v4.0.1 reports | 🟡 tags (no ASVS) | ❌ | ❌ | – |
| SSH servers (`yawast ssh`) | ✅ software and version with its CVEs (regreSSHion, sshole confirmed at `--level dangerous`, libssh bypass, Erlang/OTP RCE, and others; distribution builds compared or tentative), Terrapin, weak algorithms, host keys (weak, ROCA, Debian), sign-in methods without a credential, SSHFP (`test/labs/ssh`) | ❌ | ❌ | 🟡 templates | ❌ | ❌ | P3 S: SSH certificates, more products' CVEs |
| Framework debug mode | ✅ | 🟡 | ✅ ASP.NET | ✅ | ❌ | ❌ | – |

## Exposed files and paths

yawast probes fewer paths than Nuclei or Nikto, but confirms each by content
and checks it against the site's soft-404 page, so findings are rarely wrong.

| Issue | yawast | ZAP | Burp | Nuclei | Wapiti | Nikto | Next |
|---|---|---|---|---|---|---|---|
| Version control (Git, SVN, Mercurial, Bazaar, CVS) | ✅ all five | ✅ Git, SVN | 🟡 source disclosure | ✅ | ❌ | ✅ | – |
| `.env` and config files | ✅ `.env`, Terraform state, `WEB-INF/web.xml`, `.idea`, `.htaccess`, `web.config`, `appsettings.json`, `phpunit.xml`, Spring properties, Docker Compose and CI files, Rails' `database.yml`; PHPUnit's `eval-stdin.php` confirmed by running an echo (CVE-2017-9841) (`test/labs/config-files`) | ✅ | ❌ | ✅ 221 | ❌ | ✅ | P3 S: grow the list further from Nuclei's |
| Credential files and private keys | ✅ | ❌ | ✅ | ✅ | ❌ | 🟡 | – |
| Backups and archives | ✅ named after pages, plus archives and dumps | ✅ beta | ✅ | ✅ | ✅ | ✅ | – |
| Directory listing | ✅ | ✅ | ✅ | ✅ | ❌ | ✅ | – |
| Alias traversal (nginx off-by-slash) | ✅ the site's own file through `prefix./` and `prefix../dir/`, with a random-directory control (`test/labs/nginx-alias`) | ❌ | ❌ | 🟡 `.git/config` behind ten common prefixes | ❌ | ❌ | – |
| `.DS_Store` (and its file list followed) | ✅ | ❌ | ❌ | ✅ | ❌ | ❌ | – |
| Status and debug pages (server-status, phpinfo, ELMAH, trace.axd, actuator, monitoring metrics) | ✅ | ✅ | ✅ ASP.NET | ✅ | ❌ | ✅ | – |
| Admin consoles | 🟡 12 probes | ❌ | ❌ | ✅ 1,597 | ❌ | ✅ | P2 M, through the declarative checks below |
| Install wizards left open | ❌ | ❌ | ❌ | ✅ 227 | ❌ | 🟡 | P2 M, the same |
| API documentation | ✅ and used as targets | 🟡 Swagger UI, alpha | ✅ | ✅ | ❌ | ❌ | – |
| Path tests from a database | 🟡 96 probes and wordlists | ❌ | ❌ | ✅ | 🟡 Nikto's | ✅ 7,240 | P2: Nikto's database restricts reuse outside Nikto, so grow our own |

## Known vulnerabilities and products

The largest gap now that out-of-band testing is in. Users coming from Nuclei
expect a scanner to know thousands of specific vulnerabilities in products.

| Capability | yawast | ZAP | Burp | Nuclei | Wapiti | Nikto | Next |
|---|---|---|---|---|---|---|---|
| Technology detection | ✅ stack profile (headers, cookies, default error pages, ETag formats, page markers, proxies' front and origin tiers, versions), used to pick checks: those it rules out are skipped, and product checks need evidence of their product | ✅ Wappalyzer | ❌ | ✅ 1,182 | ✅ Wappalyzer | 🟡 favicons | – |
| Outdated or unsupported versions | ✅ 14 products, with end-of-life | 🟡 PHP, Apache, nginx | ❌ | ❌ | 🟡 16 products to CVEs | ✅ 1,302 entries | P2 M: grow the version data |
| Specific CVE probes | 🟡 ~292 (D-Link, NETGEAR, TP-Link, ASUS, TRENDnet, Tenda and DrayTek devices, UniFi OS, Unraid, Password Manager Pro, ServiceDesk Plus, Magento, Bitbucket, Jira, Confluence, SmarterMail, GoAnywhere, FortiWeb, Ivanti vTM, CrushFTP, PaperCut, Plex, JFrog Artifactory, HFS 3, MONAI Label, Kibana, GPUStack, Zabbix, Kestra, Metabase, LiteLLM, marimo, Liferay, Mirth Connect, Microsoft OMI, Apache httpd, Webmin, MinIO, nginx-ui, XWiki, calibre, InfluxDB, nginx, GlassFish, WebLogic, Openfire, Appweb, Supervisor, Tomcat (Ghostcat too), Jetty, JBoss, uWSGI, Struts, Shiro, Spring, Spring Cloud Function, Spring Cloud Gateway, Spring Security, H2, Flink, GeoServer, Jenkins, Elasticsearch, Log4j, Commons Text, bash Shellshock, Node.js, Next.js and React Server Components, Vite, Rails (Sprockets too), Django, aiohttp, Gradio, ComfyUI-Manager, n8n, Budibase, DataEase, JimuReport, Langflow, TeamCity, Nexus, PHP-FPM, the PHP 8.1.0-dev backdoor, Telerik, WordPress wp2shell, Drupalgeddon2, Joomla, ThinkPHP, PHP-CGI, Next.js middleware, ActiveMQ, Nacos, Grafana, APISIX and its Dashboard, Metabase, Airflow, Druid, HugeGraph, OFBiz, Spark, Superset, Salt API, Adminer, SkyWalking, Cacti, Craft CMS, Unomi, Ray, MLflow, kafka-ui, Spring Cloud Config, Ollama, GLPI, Zabbix, SonarQube, Icinga Web 2, WooCommerce, Cockpit CMS, GitLab, WSO2, H2O-3, Gradio, LobeChat, NextChat, Gotenberg, OpenTSDB, ntopng, ColdFusion, Rocket.Chat, Spring Data REST, CouchDB, GitList, Heartbleed and other TLS) | 🟡 ~10 | 🟡 React2Shell | ✅ 4,809 | 🟡 4 | 🟡 | **P1 L: a declarative check format, then a curated set** |
| Log4Shell, Text4Shell | ✅ out of band (`--oob`): Log4Shell's `${jndi:ldap://…}` in the headers applications log and, where the stack shows Java, in inputs, the LDAP request answered with nothing to load; Text4Shell's `${url:…}` in inputs where the stack shows Java, never `${script:…}` (`test/labs/oob`: Commons Text 1.9 and 1.10) | ✅ | 🟡 BCheck example | ✅ | ✅ Log4Shell | ❌ | – |
| React2Shell (CVE-2025-55182) | ✅ four probes, confirmed without running code | ✅ one probe, no control | ✅ | ✅ runs a shell command | ❌ | ❌ | – |
| React Server Components, later CVEs (CVE-2026-126187 typed array misframing, CVE-2025-55183 Server Function source) | ✅ by version (tentative), and observed: a misframed row in the page's own RSC payload; at `--level dangerous`, a Server Function's source returned, of which only the length and first characters are kept | ❌ | ❌ | ❌ | ❌ | ❌ | – |
| Vite dev server (CVE-2026-140097, CVE-2026-39363, CVE-2026-39364, CVE-2023-34092, and @vitejs/plugin-rsc's CVE-2025-67489) | ✅ each without reading a file or running code: the injected module returned but never run, a missing file asked for over the HMR socket, HEAD requests for `.env`, nonexistent and harmless modules named as server functions (`test/labs/vite`, `test/labs/vite-rsc`) | ❌ | ❌ | 🟡 CVE-2023-34092, CVE-2026-39363, and CVE-2026-39364, each by reading `.env` or `/etc/passwd` | ❌ | ❌ | – |
| Spring4Shell (CVE-2022-22965) | ✅ to Tomcat's access log valve, setting nothing | ✅ | ❌ | ✅ | ✅ | ❌ | – |
| Apache httpd mod_proxy SSRF (CVE-2021-40438) | ✅ the proxy made to request another page of the site itself (no third party, no callback), leaving visitors' pages correct (`test/labs/apache-proxy`) | 🟡 by version, passive | ❌ | ✅ with OAST | 🟡 by version | ❌ | – |
| Apache httpd traversal (CVE-2021-41773, CVE-2021-42013) | ✅ code execution shown by a shell echoing a sum (mod_cgi), else `/etc/passwd` read, from the stock aliases (`test/labs/apache-traversal`) | 🟡 by version, passive | ❌ | ✅ templates | 🟡 by version | ❌ | – |
| Tomcat partial PUT (CVE-2025-24813) | ✅ an inert session (no attributes) written with a partial PUT, shown loaded by a page that starts sessions; no gadget, no callback (`test/labs/tomcat`) | ❌ | ❌ | ✅ sends a URLDNS gadget, confirmed by its DNS lookup (OAST) | 🟡 by version | ❌ | – |
| Tomcat RewriteValve traversal (CVE-2025-55752) | ✅ `/WEB-INF/web.xml` read through each query parameter with `%2e%2e/`, plain `../` refused as the control (`test/labs/tomcat-rewrite`) | ❌ | ❌ | ❌ | 🟡 by version | ❌ | – |
| WordPress wp2shell (CVE-2026-63030, CVE-2026-60137) | ✅ the batch misalignment, then a condition through `author_exclude` that only selects; writes nothing | ❌ | ❌ | ✅ the batch misalignment alone | 🟡 by version | ❌ | – |
| WordPress | 🟡 users (REST API, author archives, sign-in form), path disclosure, version, validated on real sites (`test/labs/wordpress`); plugins with a check of their own (Kubio, WP Fastest Cache, WooCommerce Payments, Really Simple Security, Loginizer by its readme), and plugin routes the REST index hides or refuses (catalog, parameter guessing) | ❌ | ❌ | ✅ 197 plus 99 | ✅ plugins and themes | 🟡 | P2 M: plugin and theme versions |
| Drupal, Joomla, Magento, others | ❌ | ❌ | ❌ | ✅ | ✅ | 🟡 | P3 M |
| Home and small office devices (routers, NAS, access points) | 🟡 30 known exploited CVEs in D-Link, NETGEAR, TP-Link, ASUS, TRENDnet, Tenda and DrayTek devices, UniFi OS, Unraid and VigorConnect, each a safe proof (four at intrusive), run on the vendors' own firmware in QEMU (`test/labs/firmware`) or their own software | ❌ | ❌ | ✅ | ❌ | 🟡 HNAP, and a D-Link `login.cgi` | P3: more devices |
| Network appliances (Citrix, Fortinet, Ivanti, Palo Alto) | ❌ | ❌ | ❌ | ✅ | ✅ | 🟡 | P3, through declarative checks |
| User-written checks | ❌ | ✅ scripts | ✅ BChecks | ✅ templates | ❌ | ✅ user databases | **P1 M**: the same format |

The declarative format (already proposed in `parity.md` as the plugin
system's replacement) is the lever here: request, match, extract, and a rule,
in YAML, like `files.yaml` generalized. It turns CVE probes, admin consoles,
install wizards, default logins, and user-written checks into data, and could
read a safe subset of Nuclei templates (MIT licensed).

## APIs and GraphQL

| Issue | yawast | ZAP | Burp | Nuclei | Wapiti | Nikto | Next |
|---|---|---|---|---|---|---|---|
| GraphQL endpoint found | ✅ | 🟡 alpha | ✅ | ✅ | ❌ | ❌ | – |
| Introspection enabled | ✅ | 🟡 alpha | ✅ | ✅ | ❌ | ❌ | – |
| Field suggestions with introspection off | ✅ common field names misspelled; reported only with introspection off (`test/labs/graphql`) | ❌ | ✅ | ✅ | ❌ | ❌ | – |
| GraphQL IDEs exposed (GraphiQL, Playground) | ✅ GraphiQL, Playground, Apollo Sandbox and Explorer, Altair, Voyager | ❌ | ❌ | ✅ | ❌ | ❌ | – |
| Batching and aliases (rate-limit bypass) | ✅ array batching reported; 100 aliases recorded with the endpoint (every server tested allows them) | ❌ | ❌ | ✅ | ❌ | ❌ | – |
| Queries over GET, or any content type (CSRF) | ✅ `mutation { __typename }` as a form post, multipart, text/plain, and GET; found on GraphQL Yoga's defaults, express-graphql, and graphene-django with `csrf_exempt` | ❌ | ✅ | ✅ | ❌ | ❌ | – |
| Injection through GraphQL arguments | ✅ | ✅ | ✅ | ❌ | ❌ | ❌ | – |
| OpenAPI published | ✅ | 🟡 | ✅ | ✅ | ❌ | ❌ | – |
| SOAP action spoofing | ✅ a read-only operation's body with another read-only operation's action; reports the server running either rather than a fault (`test/labs/soap`: PHP's SoapServer and spyne run the body's, Apache CXF refuses) | ✅ | ❌ | ❌ | ❌ | ❌ | – |
| API operations answered without credentials, or with made-up ones | ✅ from OpenAPI security requirements and the app's own token-signed requests: no credentials, then a random token, key, or Basic pair (`test/labs/api-access`) | 🟡 by hand | 🟡 by hand | ❌ | ❌ | ❌ | – |
| Answers with fields the API description doesn't document | ✅ each GET answer against its response schema; sensitive names reported | ❌ | ❌ | ❌ | ❌ | ❌ | – |
| Older API versions still served (and without credentials) | ✅ `/v1/` beside `/v2/`, after a version that can't exist | ❌ | ❌ | ❌ | ❌ | ❌ | – |
| MCP servers found (stateless, sessions, HTTP+SSE) | ✅ at the usual paths, crawled URLs, or `--mcp` | 🟡 MCP Integration add-on, given the URL | 🟡 MCP Server Scanner BApp; Burp Suite DAST as an API site | 🟡 detection templates | ❌ | ❌ | – |
| MCP authentication: none, made-up tokens, sessions as auth | ✅ (`test/labs/mcp`) | ❌ | 🟡 BApp | 🟡 exposed servers | ❌ | ❌ | – |
| MCP protocol: Origin, `Mcp-Method`/`Mcp-Name` against the body, session IDs, sessions after `DELETE`, OAuth metadata | ✅ | ❌ | 🟡 BApp (no header mismatch, no passive metadata) | ❌ | ❌ | ❌ | – |
| MCP tool poisoning, hidden text, escapes in output, rug pulls | ✅ by rules, no LLM service | ❌ | ❌ | ❌ | ❌ | ❌ | – |
| Injection through MCP tool and prompt arguments | ✅ read-only tools at every level, writes at intrusive, destructive never | 🟡 generic rules over the tools | 🟡 BApp | ❌ | ❌ | ❌ | – |
| MCP: cross-user access, OAuth audience and consent, same-id response leaks | ❌ | ❌ | 🟡 BApp | ❌ | ❌ | ❌ | P2 M |
| gRPC services found (native over HTTP/2, cleartext or TLS; gRPC-Web) | ✅ the target, `--grpc`, and the site's gRPC-Web calls | 🟡 gRPC add-on, gRPC-Web's text form only | 🟡 manual BApps (gRPC-Web Coder, Blackbox Protobuf) | 🟡 `nuclei/grpc` JS module, no templates | ❌ | ❌ | – |
| gRPC schemas: reflection, `.proto`, descriptor sets | ✅ all three | ❌ | ❌ | 🟡 reflection, protoset | ❌ | ❌ | – |
| gRPC without a schema (captured calls, by field number) | ✅ from the browser | 🟡 recorded gRPC-Web text | 🟡 by hand | ❌ | ❌ | ❌ | – |
| gRPC posture: reflection, cleartext, channelz and CSDS, error details, gRPC-Web CORS | ✅ (`test/labs/grpc`) | ❌ | ❌ | ❌ | ❌ | ❌ | – |
| gRPC authentication: per method, streams too; made-up tokens | ✅ read-only methods (writes at intrusive) | ❌ | ❌ | ❌ | ❌ | ❌ | – |
| Injection through gRPC fields | ✅ read-only methods at every level, writes at intrusive, destructive never | 🟡 gRPC-Web text | ❌ | ❌ | ❌ | ❌ | – |
| gRPC transcoding gateways: methods as JSON at their gRPC paths, and around authentication | ✅ (`test/labs/grpc`: grpc-gateway) | ❌ | ❌ | ❌ | ❌ | ❌ | – |
| gRPC message-size and decompression limits | ✅ intrusive, one message each | ❌ | ❌ | ❌ | ❌ | ❌ | – |
| gRPC streaming methods fuzzed | ❌ | ❌ | ❌ | ❌ | ❌ | ❌ | P3 M |
| JSON-RPC endpoints found, and their methods (OpenRPC, `system.listMethods`, captured calls) | ✅ 2.0 and 1.0 | 🟡 generic JSON | 🟡 generic JSON | ❌ | ❌ | ❌ | – |
| JSON-RPC products with open control (Ethereum admin/debug and accounts, aria2, Transmission, Kodi, Bitcoin Core) | ✅ (`test/labs/jsonrpc`: geth, aria2, Transmission) | ❌ | ❌ | 🟡 Ethereum detection, debug and txpool | ❌ | ❌ | – |
| JSON-RPC authentication matrix, made-up tokens, error data, CORS, batching | ✅ | ❌ | ❌ | ❌ | ❌ | ❌ | – |
| JSON-RPC over WebSocket | ❌ | ❌ | ❌ | ❌ | ❌ | ❌ | P3 M |

## TLS

No DAST tool comes close; the comparison here is testssl.sh and SSL Labs.
`tls.md` goes further: every TLS check yawast makes, compared with
testssl.sh, SSLyze, sslscan, nmap, Nuclei, SSL Labs, Nessus, and Hardenize.

| Capability | yawast | ZAP | Burp | Nuclei | Wapiti | Nikto | Next |
|---|---|---|---|---|---|---|---|
| Protocol versions (SSLv2 to TLS 1.3) | ✅ | 🟡 alpha | ❌ | ✅ | ✅ via sslscan | ❌ | – |
| Cipher suites, key exchange, signature algorithms | ✅ every suite, DH and ECDH groups, post-quantum | 🟡 alpha | ❌ | 🟡 weak ciphers | ✅ via sslscan | ❌ | – |
| Certificate and chain (expiry, hostname, trust in six root stores, revocation, CT, weak keys, distrusted CAs) | ✅ 24 rules | ❌ | 🟡 one issue | ✅ 6 templates | ✅ | 🟡 hostname | – |
| Vulnerabilities (Heartbleed, ROBOT, padding oracles, CCS, Ticketbleed, DROWN, ALPACA, Opossum, STARTTLS command injection) | ✅ each probe run against the real vulnerable release and its fix in CI (`.github/workflows/tls-labs.yml`) | 🟡 Heartbleed | ❌ | 🟡 | 🟡 Heartbleed | ❌ | – |
| Renegotiation, compression, EMS, fallback SCSV, 0-RTT, stapling, intolerance | ✅ | ❌ | ❌ | ❌ | 🟡 | ❌ | – |
| STARTTLS (14 protocols, MS-SQL included, detected without being told) and other ports, DANE | ✅ | ❌ | ❌ | 🟡 | ❌ | ❌ | – |
| Grade, client simulation, and a remediation plan with each change's cost to clients | ✅ SSL Labs' guide; real clients' captured handshakes, refreshed weekly; the plan applied to a real nginx and rescanned (`test/labs/tls-remediation`) | ❌ | ❌ | ❌ | ❌ | ❌ | – |
| The application's other hosts, session ticket key rotation, CT against CAA, what breaks when | ✅ `--tls-hosts all`, `tls.ticket-key` (with `--baseline`), `--ct-watch`, the `tls.calendar` observation | ❌ | ❌ | ❌ | ❌ | ❌ | – |

## DNS and mail

| Capability | yawast | ZAP | Burp | Nuclei | Wapiti | Nikto | Next |
|---|---|---|---|---|---|---|---|
| Subdomain takeover | ✅ 18 services | ❌ | ❌ | ✅ 73 services | ✅ | ❌ | P2 S: more services |
| Zone transfer, CAA, DNSSEC | ✅ | ❌ | ❌ | ✅ CAA, DNSSEC | ❌ | ❌ | – |
| Name server redundancy (one name server, or all in one subnet) | ✅ | ❌ | ❌ | 🟡 NS records detected, not judged | ❌ | ❌ | – |
| SPF, DKIM, DMARC | ✅ 17 rules | ❌ | ❌ | 🟡 detected | ❌ | ❌ | – |
| MTA-STS, TLS-RPT, BIMI, DANE for mail | ✅ | ❌ | ❌ | 🟡 TLSA | ❌ | ❌ | – |
| SMTP (open relay, STARTTLS, VRFY, EXPN) | ✅ | ❌ | ❌ | 🟡 | ❌ | ❌ | – |
| Mail client autoconfig and ports | ✅ | ❌ | ❌ | ❌ | ❌ | ❌ | – |

## CI and reporting

| Capability | yawast | ZAP | Burp | Nuclei | Wapiti | Nikto | Next |
|---|---|---|---|---|---|---|---|
| Single binary or image, no setup | ✅ | 🟡 Docker | ❌ needs a DAST server | ✅ | 🟡 pip | 🟡 Perl or Docker | – |
| Official GitHub Action | ✅ | ✅ 4 | 🟡 Dastardly, unmaintained | ✅ | ❌ | ❌ | – |
| Exit code follows findings | ✅ `--fail-on` | ✅ | ✅ | ✅ | ❌ | ❌ | – |
| SARIF | ✅ with rule pages | 🟡 Automation Framework only | ❌ | ✅ | ❌ | ❌ | – |
| JUnit | ✅ | ❌ | ✅ | ❌ | ❌ | ❌ | – |
| Markdown summary | ✅ | ✅ | ❌ | ✅ | ✅ | ❌ | – |
| HTML report with full evidence | ✅ | ✅ | ✅ | ❌ | ✅ | ✅ | – |
| PDF report | ✅ the HTML report printed by headless Chrome, page numbers and bookmarks, nothing loaded from the network | ✅ report template | ❌ print the HTML | ❌ | ❌ | ❌ | – |
| Baselines (fail only on new) | ✅ fingerprints | 🟡 rules file | ❌ | 🟡 issue-tracker dedupe | ❌ | ❌ | – |
| Ignore rules with reasons and expiry | ✅ | 🟡 IGNORE per rule | ❌ | ❌ | ❌ | ❌ | – |
| App-only profile, URL scope | ✅ | ✅ policies, scope | ✅ | ✅ | ✅ | 🟡 | – |
| Versioned report schema | ✅ published JSON Schema | ❌ | ❌ | ❌ | ❌ | ❌ | – |
| Issue tracker export (GitHub, Jira) | ❌ | 🟡 GitHub issues | ✅ | ✅ | ❌ | ❌ | P3 M |
| AI agent interface (MCP) | ✅ | ✅ add-on | 🟡 Burp AI | ❌ | ❌ | ❌ | – |
| Routes through a proxy (Burp) | ✅ every request, including raw ones | ✅ | n/a | ✅ | ✅ | ✅ | – |

## Where yawast leads

- **TLS, DNS, and mail**: nothing here comes close. A pentester gets an SSL Labs
  grade's worth of detail, plus the domain's mail posture, in the same run;
  every vulnerability probe is checked in CI against the real vulnerable
  release beside its fix; and the remediation plan says what each change
  fixes and which real clients it would lock out, with the configuration to
  paste in.
- **Second-order SQL injection**: found at the page that uses the stored
  value, named by a marker the database's error quotes, or confirmed by
  switching an edit form between quotes and doubled quotes (no error
  message needed), with the record put back; on pages only another of the
  scan's accounts is shown, too.
- **Accounts, end to end**: with an inbox and accounts it registers,
  yawast takes an account through activation, reset (two-factor on too),
  password and email changes, its session list, deletion, and an
  administrator's actions, and checks each against what should happen.
  No other tool here does any of it.
- **Compliance framing**: reports by PCI DSS v4.0.1, OWASP ASVS 5.0, NIST
  SP 800-53 Rev. 5.2.0, the OWASP Top 10 (2025 and 2021), the CWE Top 25,
  or the OWASP API Security Top 10, with each requirement or category marked
  tested, not tested, or out of a scan's reach.
- **Precision**: injection findings are confirmed before they're reported
  (split markers, repeated boolean rounds, escalating delays, parsed XSS
  contexts), and exposed-file findings are checked against soft-404 pages.
  Fewer findings to triage by hand is worth a lot in CI.
- **CI fit**: baselines, ignore rules with expiry, SARIF with rule pages,
  JUnit, Markdown, an app profile, a published schema, and one binary.
- **Findings others don't make**: cookie prefixes, CSP bypass hosts and nonce
  strength, user enumeration by timing, security.txt, `.DS_Store` contents
  followed, secrets in source maps, internal IPs to Host-less requests, DOM
  flows by static taint analysis, passwords, tokens, and personal data a
  page sends to analytics, session replay, and error reporting, password
  rules against NIST SP 800-63B-4, sessions that survive sign-out,
  predictable session and CSRF tokens found without being asked, JSONP
  endpoints that defeat a CSP, WebSockets another site's page can open as the
  visitor, server-side JSON injection, type confusion, mass assignment, expired
  JWTs accepted, ECB-encrypted cookies, cross-site script inclusion, BREACH
  (only where a secret and a reflection share a compressed body), sessions
  that survive inactivity, server clocks out of step, name servers in one
  subnet, and session ticket keys left unrotated.
- **Safe confirmation of known CVEs**: Tomcat partial PUT, Apache mod_proxy
  SSRF, React2Shell, the Vite dev server bugs, and the others are shown
  without a callback, a gadget, a file read, or a payload that runs anything
  harmful. Where Nuclei has the same CVE, its template usually reads a
  secret (`.env`, `/etc/passwd`) or runs a command to prove it.

## Complementing Burp

For a pentester, yawast is most useful run through Burp (`--proxy`): every
request it sends lands in Burp's history and site map, so the crawl, the API
operations it found, and the proof-of-concept requests are there to pick up in
Repeater, and Burp's own passive checks see the traffic.

What yawast adds to a Burp-led test:

- **TLS, DNS, and mail**, which Burp barely covers (one certificate issue).
- **Accounts, end to end**, which Burp leaves to the tester (above).
- **Breadth Burp leaves to extensions**: exposed files, VCS directories,
  backups, admin consoles, outdated software, vulnerable JavaScript, secrets,
  source maps, user enumeration, missing headers Burp doesn't report
  (X-Content-Type-Options, Referrer-Policy, Permissions-Policy), SameSite,
  cookie prefixes, security.txt, and subdomain takeover.
- **A report to start from**: each finding with its evidence, in the HTML
  report (see the site's Reporting page).

Burp issue types the tables leave out, none of which yawast reports:

- ~~Worth adding: SQL statement in request parameter, password returned in
  later response, and long redirection response~~ (done; in the tables).
- Left out: **XML entity expansion** (a denial-of-service probe),
  **path-relative style sheet import** (needs a browser's quirks mode),
  **JSON Web Key Set disclosed** (public keys, by design), and the
  informational input-handling issues (input returned, suspicious input
  transformation, referer- and user agent-dependent responses), which are
  leads for manual testing rather than findings.

What would make it a better partner:

- **Import Burp's saved items** (P1 S, above), so yawast tests what the tester
  already explored, signed in.
- **More out-of-band classes**: Collaborator still covers more (payloads in
  every header). Email header injection yawast proves through its inbox.
- ~~**HTTP/2 request smuggling**: H2.CL~~ (done; H2.TE and H2.CL at
  `--level dangerous`).

## The backlog, in order

1. **Signed-in testing**, building on the login support (all S): ~~session
   fixation, session valid after sign-out~~ (done), ~~signed-in pages that work
   without the session~~ (done), ~~cacheable signed-in pages~~ (done), ~~cache deception~~ (done).
2. **Inputs for CI and pentesters** (S each): HAR, Postman, and Burp XML
   imports; ~~OAuth2 client credentials; TOTP~~ (done).
3. ~~**Active JWT tests** (M): signature not verified, `alg: none` accepted,
   injected keys.~~ Done, with `jku` and `x5u` out of band.
4. **The declarative check format** (M), then a curated set: high-impact CVEs
   (the Nuclei KEV set as a guide; React2Shell and Spring4Shell are done, each validated against a lab in `test/labs/`), admin
   consoles, install wizards, more products' default logins (generic default
   credentials are done). Users can write their own.
5. ~~**Out-of-band testing** (L): SSRF, blind XXE, blind command injection,
   Log4Shell~~ (done, with `--oob`). Next on it (S each): ~~Text4Shell, blind
   SSTI and code injection~~ (done), ~~email headers~~ (done, through the inbox), ~~`jku` and `x5u`, SSRF payloads in
   headers~~ (done). ~~SQL injection out of band, and second-order~~ (done).
6. ~~**Stored XSS** (M)~~ (done).
7. ~~**OWASP ASVS 5.0**~~: mapped (`dev-docs/asvs.md`, `--compliance asvs`),
   and the gaps a scan can reach closed; see that file for what's left.
   ~~**NIST SP 800-53**~~: mapped the same way (`dev-docs/nist-800-53.md`,
   `--compliance nist-800-53`), every control a scan can observe tested.
8. **Smaller checks** (S): ~~serialized objects, ViewState~~ (done), ~~GraphQL
   suggestions and CSRF~~ (done), ~~CORS trusted subdomains and `http://` origins~~
   (done), ~~403 bypasses~~ (done), ~~sensitive data in URLs~~ (done), ~~generic
   PUT~~ (done), ~~CSWSH~~ (done), ~~predictable session tokens, JSONP,
   hidden parameters~~ (done), ~~cloud metadata~~ (done).
9. **Larger, lower priority** (M): ~~code injection~~ (done), ~~request
   smuggling~~ (HTTP/1.1 done; H2.TE and H2.CL at dangerous), ~~file upload~~ (done), click-through
   crawling, WordPress plugins, ~~SOAP~~ (done).

Keep this file current as these land, as with `parity.md`.

## Sources

Read 2026-12-05, from each project's own documentation and source. The rows
added since (look-alike CORS origins, alias traversal, and the Apache, Tomcat,
and WordPress CVEs) were checked on 2026-12-08 against the current ZAP
extensions, Nuclei templates, Wapiti, and Nikto source; Burp's issue list
didn't show any of them.

The rows added on 2026-12-12 (out of band, hidden parameters, predictable
session tokens, JSONP, and the Vite, React, and Log4Shell CVEs) were checked
against the `nuclei-templates` tree at v10.5.4, the `zap-extensions` add-ons,
Wapiti 3.3.7's modules, and Nikto's plugins. Burp's issue list is drawn in
the browser; every Burp cell was checked against it, rendered in headless
Chrome, on 2026-12-12 (183 issue types). Param Miner and Sequencer, which
the hidden-parameter and session-token rows name, are an extension and a
manual tool, not issue types.

The rows added on 2026-12-15 (the OWASP ASVS work: accounts end to end, JSON
and CSV injection, type confusion, mass assignment, hostile uploads, DOM
clobbering, XSSI, obsolete plug-ins, expired JWTs, ECB cookies, cookie
prefixes, HTTP/2 forbidden fields and H2.TE, `ws://`, exit warnings,
databases open to anyone, default credentials, and compliance framing) were
checked against the default branches of `zap-extensions` (with the
SasanLabs JWT and file-upload add-ons), `nuclei-templates`, Wapiti, and
Nikto, and Burp's issue list (184 issue types), on 2026-12-15. ZAP's alerts
numbered 2000xx to 2200xx come from the OWASP PTK browser module, not its
scan rules. Nuclei's `network/` and `javascript/` templates need host:port
targets, and its `dast/` templates need `-dast`.

The rows added on 2026-12-16 (BREACH, server clocks, the idle timeout, name
server redundancy, and the TLS rows for the remediation plan, the
application's other hosts, ticket keys, CT watch, and the calendar) were
checked against the default branches of `zap-extensions` and
`nuclei-templates` and Burp's issue list, rendered in headless Chrome, that
day. ZAP's only BREACH mention is a reference link in an unrelated rule, and
Nuclei's name server templates record NS records without judging them.

- ZAP: <https://www.zaproxy.org/docs/alerts/> and each alert page; the packaged
  scan scripts and `API-Minimal.policy` in `zaproxy/zaproxy/docker`; the
  authentication, OAST, import, and report-generation pages under
  <https://www.zaproxy.org/docs/desktop/addons/>.
- Burp: <https://portswigger.net/burp/documentation/scanner/vulnerabilities-list>
  (rendered in headless Chrome: the table is drawn by script) and the issue
  pages; the scanner, crawling, authenticated scanning, API
  scanning, Collaborator, BChecks, and DAST CI/CD documentation; Dastardly from
  archived pages (2025).
- Nuclei: the `nuclei-templates` tree at commit `2f63786` (counts are files in
  the tree; the README's own counts are lower); <https://docs.projectdiscovery.io/>.
- Wapiti: the source at commit `e4016c8` (`wapitiCore/attack`, presets in
  `modules/core.py`); <https://wapiti-scanner.github.io/>.
- Nikto: the source at commit `312645d` (plugins, `db_tests`,
  `nikto.conf.default`); <https://github.com/sullo/nikto/wiki>.

Where a tool's documentation doesn't say whether it checks something, the
table says ❌ for absent and leaves out "how" for present; corrections are
welcome.
