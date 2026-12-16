# Vulnerability labs

Real, vulnerable software in Docker, for researching and re-validating the
checks that report a CVE or confirm a flaw in a browser. yawast reports a CVE only when it can show the flaw
is exploitable, without exploiting it; each lab holds vulnerable and fixed
versions (and look-alikes that aren't exploitable) so a check's probes can be
measured against the real thing, not a description of it. xenon then
simulates the behavior the check relies on, for the integration suite.

Every service binds to 127.0.0.1 only. These images are vulnerable: don't
expose them.

| Lab | Check | Services |
|---|---|---|
| [el](el/) | `inject.ssti` (`inject.el`) | SpEL (expression and `#{}` template), Jakarta EL, OGNL (expression and Struts-style `%{}`), MVEL, and JEXL in a Spring Boot app, with results shown, only exceptions shown, generic errors, blind, and safe |
| [tomcat-rewrite](tomcat-rewrite/) | `apps.tomcat.rewrite`, `inject.path-traversal` on Java | Tomcat 9.0.108, 10.1.44, and 11.0.10 (CVE-2025-55752) and 9.0.109, 10.1.45, and 11.0.11, each with RewriteValve rules copying a query parameter into the path (one and two directories down, with a suffix), a rule allowing only safe characters, a path-only rule, and JSPs with their own traversal (`getResourceAsStream`, `getRealPath`) and with a canonical-path check |
| [tomcat](tomcat/) | `apps.tomcat.*`, `discovery.tomcat-version`, Tomcat in `discovery.files`, `software.versions`, and the stack profile, false positives on Tomcat | Tomcat 11.0 and 9.0 (stock; consoles open with the documented example password; with strong passwords; hardened), 8.5.20 with PUT enabled (CVE-2017-12617), 8.5.23 (fixed); 9.0.98, 10.1.34, and 11.0.2 with writes, partial PUT, and sessions in files (CVE-2025-24813), their fixes, and each condition missing |
| [wp2shell](wp2shell/) | `apps.wordpress.wp2shell` (CVE-2026-63030, CVE-2026-60137) | WordPress 7.0.1 and 6.9.4 (vulnerable; with plain permalinks, its version hidden, no published post), 7.0.2 and 6.9.5 (fixed), 6.8.3 (not probed: the probe would crash it) |
| [deserialization](deserialization/) | `inject.deserialization` | pickle (Flask), PHP `unserialize`, Java `ObjectInputStream` (Tomcat), Ruby `Marshal` (Sinatra), node-serialize (Express), .NET BinaryFormatter and Json.NET `TypeNameHandling.All`, each with a safe twin; vulhub's pickle app, fastjson 1.2.24 and 1.2.45, Jackson 2.8.8, Shiro 1.2.4, and XStream 1.4.15 |
| [ldap](ldap/) | `inject.ldap`, `auth.ldap-login` | PHP `ldap_search`, Flask and ldap3, JNDI on Tomcat, Express and ldapjs, go-ldap, and System.DirectoryServices.Protocols against OpenLDAP, in searches, lookups, and sign-ins, errors shown and hidden, each with an escaping twin; Moonraker 0.9.3 and 0.10.0, and Thunderdome 1.16.2 and 1.16.3 |
| [password-policy](password-policy/) | `auth.password-policy` | Gitea (default and complex), Keycloak (no policy and strict), Django allauth, Devise, Joomla, and Moodle registration, with their password rules as installed or configured stricter |
| [privacy](privacy/) | `privacy.leaks` | A site using PostHog (session recording), Sentry, Segment, Mixpanel, Datadog RUM (session replay), rrweb, and GA4 from npm, misconfigured as often seen and configured to keep data private, with a sink standing in for the vendors on another host |
| [viewstate](viewstate/) | `http.viewstate` | ASP.NET WebForms on Mono (with and without a MAC, and encrypted); MyFaces 2.2 and Mojarra 2.1 and 2.2 on Tomcat 9 (client-side state encrypted and not, and server-side) |
| [wordpress](wordpress/) | `apps.wordpress`, `software.versions`, `auth.user-enum`, false positives on WordPress | WordPress 7.1 and 6.2 (in a subdirectory, plain permalinks) with popular plugins, and a hardened site |
| [xml](xml/) | `inject.xml`, `inject.xxe` | XPath, XML, XInclude, and XSLT injection, and XXE, on lxml, PHP (libxml2, libxslt), and the JDK (Xerces, Xalan XSLTC), with results shown, errors only, generic errors, and safe |
| [legacy-tls](legacy-tls/) | `tls.certificate`, `tls.config`, `tls.grade` | OpenSSL servers Go's TLS can't complete a handshake with (a DSA certificate, DHE-DSS suites alone), one with both an RSA and an ECDSA certificate, and OpenSSL 1.0.1f serving RSA and DHE export suites (FREAK, Logjam) with a 512-bit DH group; and badssl.com's cases reproduced (9481–9487, checked by `findings.py`): 3DES and RC4 as a fallback and alone, a server's own 1024-bit DH group, nginx 1.10's built-in prime, and a proxy that silently drops some connections, large ClientHellos more often |
| [tls-vulns](tls-vulns/) | `tls.heartbleed`, `tls.ccs-injection`, `tls.padding-oracle`, `tls.opossum`, `tls.features`, `tls.config` | OpenSSL built from source, each vulnerable release beside its fix: 1.0.1f, g, h, and u (Heartbleed, CCS injection, SSL 2.0, POODLE, compression, fallback SCSV), 1.0.1f on secp160r1, 0.9.8k (insecure renegotiation), 1.0.2g and h (CVE-2016-2107); Apache httpd 2.4.63 and 2.4.64 (Opossum); checked by `validate.py` |
| [tls-ticket-keys](tls-ticket-keys/) | `tls.ticket-key`, `tls.ticket.key-not-rotated` | nginx with a ticket key file kept across restarts, and nginx with its own key, compared with a backdated baseline, checked by `validate.py` |
| [tls-remediation](tls-remediation/) | `tls.remediation` | A weak nginx, and one given the configuration yawast proposes, rescanned to confirm the plan's fixes, checked by `validate.py` |
| [tls-alpaca](tls-alpaca/) | `tls.alpaca-services` | A site and, on its host, Pure-FTPd (its certificate, any ALPN), vsftpd 3.0.5 (its certificate, ALPN enforced), and IMAPS with another name's certificate, from a lab CA, checked by `validate.py` |
| [tls-hosts](tls-hosts/) | `--tls-hosts all`, `http.origins`, `tls.hosts.inconsistent` | One nginx serving an application's four HTTPS hosts under `localtest.me`, two configured differently, and a third-party script, checked by `validate.py` |
| [prototype-pollution-server](prototype-pollution-server/) | `inject.prototype-pollution-server` | An Express API deep-merging JSON bodies with lodash 4.17.4 (CVE-2018-3721) and 4.17.21, on Express 4.21 with cors and 4.17 without; checked by `validate.py` |
| [auth-abuse](auth-abuse/) | `auth.lockout`, `auth.password-reset`, `auth.account-lifecycle` | A small site with sign-up, sign-in, and password reset, vulnerable and fixed: lockout races and `X-Forwarded-For`, reset link races and email limits, sign-up enumeration, unconfirmed sign-in; Mailpit as the inbox; checked by `validate.py` |
| [h2-smuggling](h2-smuggling/) | `http.smuggling.h2` | Varnish 6.6.0 (CVE-2021-36740, H2.CL) and 6.6.1 with HTTP/2 on, behind haproxy for TLS, in front of a Python back end that reads each body; checked by `validate.py` |
| [idle-timeout](idle-timeout/) | `auth.idle-timeout` | A small sign-in app whose sessions end after 30 seconds idle, and one whose never do, checked by `validate.py` |
| [clock](clock/) | `http.clock` | Python's HTTP server ten minutes behind under libfaketime, and one on the real clock, checked by `validate.py` |
| [mssql](mssql/) | `yawast tls --starttls mssql` | SQL Server 2022, TLS carried in TDS PRELOGIN packets, checked by `validate.py` |
| [starttls-injection](starttls-injection/) | `tls.starttls-injection` | Postfix 2.7.2 (CVE-2011-0411) and 2.7.3, built from source, checked by `validate.py` |
| [robot](robot/) | `tls.robot` | Erlang/OTP 20.1.6 (a ROBOT oracle, CVE-2017-1000385) and 20.1.7 (the fix), OpenSSL with RSA key exchange, and both OTP servers behind a proxy that drops some connections, checked by `validate.py` |
| [tls-clients](tls-clients/) | `tls.clients` | OpenSSL 3.5 servers (TLS 1.3 only; TLS 1.2 in the server's and the client's order; ChaCha20 and P-521 alone) and OpenSSL 1.0.1f (TLS 1.0 only), with a script comparing the simulation with the real clients |
| [starttls](starttls/) | `yawast tls --starttls` | Dovecot (LMTP, ManageSieve), INN (NNTP), xrdp (RDP), and MySQL 8.4, each negotiating TLS in-band |
| [breach](breach/) | `http.breach` | Caddy serving a page with an anti-forgery token that echoes a query parameter, gzip-compressed and not, and a compressed page with no secret |
| [proxy](proxy/) | `recon.proxy`, the stack profile's tiers and error page fingerprints | nginx, HAProxy, Envoy, Varnish, Apache `mod_proxy`, and Squid in front of Apache httpd, nginx, and Tomcat, and Apache, nginx, Tomcat, and Express alone |
| [desync](desync/) | `http.desync`, `http.desync.confirm`, `http.http2` | Apache httpd 2.4.52 (CVE-2022-22720) and 2.4.53, with and without `mod_reqtimeout`; Varnish 7.0.1 (CVE-2022-23959) and 7.0.2 on `synth` responses; nginx; Envoy with HTTP/2 hidden behind ALPN, and nginx with and without HTTP/2 |
| [smuggling](smuggling/) | `http.smuggling` | HAProxy 2.0.5 in legacy mode (CVE-2019-18277), 2.0.24 (legacy and HTX, CVE-2021-40346), the latest 2.0, and 3.0, and nginx, in front of gunicorn 19.9 and 22 and Python's `http.server` |
| [ssi](ssi/) | `inject.ssi` | A Flask application reflecting a parameter, directly and behind Apache httpd (mod_include's output filter), nginx (`ssi on`), and Varnish (`do_esi`) |
| [upload](upload/) | `http.upload` | PHP upload handlers (no checks, type checked, extension blocklist, image check, safe) on the official PHP image, Debian's PHP, and a legacy AddHandler and SSI setup; Express with multer; a JSP upload on Tomcat |
| [stored-xss](stored-xss/) | `inject.xss.stored` | A Flask application showing how stored XSS happens (same page, another page, a script, a sanitizer, an allowlist, a URL field, a JSON API, moderation), WackoPicko, DVWA, Gogs 0.12.8 (CVE-2022-31038), and MantisBT 2.15.0 (CVE-2018-14504) |
| [escaping](escaping/) | `inject.xss` (the character-survival probe) | PHP's htmlspecialchars, addslashes, strip_tags, and json_encode, Jinja2, and EJS, each in a context it's commonly misused in |
| [oob](oob/) | `inject.ssrf`, `inject.cmdi`, `inject.xxe`, `apps.log4shell`, `apps.text4shell`, `http.jwt.forgery` (`jku`), `inject.code`, `inject.ssti` (out of band) | A self-hosted interactsh-server and targets resolving through it: SSRF, command injection, XXE, Log4Shell, Text4Shell (Commons Text 1.9 and 1.10), JWT `jku` (PyJWT), blind code injection (the code lab's interpreters), and blind template injection (Jinja2, Mako, Tornado, Twig, Smarty, Nunjucks, EJS, Pug, ERB) |
| [config-files](config-files/) | `discovery.files`, `apps.phpunit` | A project directory served by nginx and by Apache httpd: Terraform state, `WEB-INF`, `.idea`, `.htaccess`, `web.config`, `appsettings.json`, `phpunit.xml`, Spring properties, Docker Compose, CI files, `database.yml`; PHPUnit 5.6.2 and 5.7.27 in a served `vendor/` |
| [cookie-injection](cookie-injection/) | `inject.cookie.attribute`, `inject.cookie.reflected` (`inject.crlf`) | Preferences remembered from the query string: by hand-built Set-Cookie in PHP and Express, and through PHP's `setcookie`, Flask's `set_cookie`, and Express's `res.cookie`; an allow-list |
| [exposed-services](exposed-services/) | `network.ports` (exposed services) | vsftpd, busybox telnetd, x11vnc, MySQL, PostgreSQL, Redis, and MongoDB on their standard ports |
| [payment-pages](payment-pages/) | `http.payment` | Checkouts modeled on Bootstrap's example, Stripe Elements, and Braintree Hosted Fields, over HTTPS, with a strict policy, and over HTTP |
| [debug-tools](debug-tools/) | `http.debug` | Django Debug Toolbar, Laravel with Debugbar and Clockwork, Symfony's profiler, ChromePhp and FirePHP, and rack-mini-profiler, each on its real framework; Django with DEBUG off |
| [cgi](cgi/) | `apps.shellshock`, `http.optionsbleed`, `http.files.cgi-env` | Apache with a CGI script under bash 4.3 (as released, patch 26) and patched bash, the stock printenv and test-cgi; httpd 2.4.27 and 2.4.28 with `.htaccess` files that `<Limit>` an unknown method |
| [open-proxy](open-proxy/) | `http.open-proxy`, `http.host-routing`, `http.httpoxy`, `inject.ssrf` (headers) | Squid (open, tunnel-only, reverse), Apache (`ProxyRequests On`, `ProxyPass`), nginx (`proxy_pass http://$host`, fixed), PHP-FPM with Guzzle 6.2.0 (httpoxy, and fixed), a blog fetching the Referer; dnsmasq and interactsh keep it all on the Docker network |
| [ssrf](ssrf/) | `inject.ssrf`, `inject.ssrf.cloud-metadata` | Fetchers in Python (requests, urllib), PHP (file_get_contents, cURL), and Node.js (fetch), from careless to filtered to safe, and a fake cloud metadata service at 169.254.169.254 |
| [rfi](rfi/) | `inject.rfi` | PHP 8.3 with `allow_url_include` on: `include($page)`, `include($page . '.php')`, a page reading the URL (file reading, not inclusion), and an allow-list |
| [code](code/) | `inject.code` | The same eight pages in PHP, Python (Flask), Ruby (Sinatra), Perl (Mojolicious), and Node.js (Express): eval of the whole value, of string literals with the result shown, with only errors shown, with nothing shown, with errors swallowed, and SQL injection (SQLite) as a negative |
| [ui-injection](ui-injection/) | `inject.xss` (CSS injection, link manipulation, form action hijacking, `<base>`) | The same six pages in Jinja2 (Flask), EJS (Express), PHP's htmlspecialchars, and Go's html/template, each escaping HTML the default way and checking URLs for http(s) or a path |
| [cache-deception](cache-deception/) | `http.cache-deception` | nginx and Varnish caches (static extensions, `/static/`, ignoring or honoring the origin's headers) in front of Spring Boot, PHP on Apache, Rails, and Flask and PHP behind a resolving nginx |
| [websocket](websocket/) | `http.websocket` | WebSockets with a cookie session on ws (Express), Socket.IO, Django Channels, gorilla/websocket, Spring STOMP, ASP.NET Core SignalR, and Rails ActionCable, each without an origin check (as tutorials leave them) and with the framework's own |
| [nginx-alias](nginx-alias/) | `http.alias-traversal` | nginx with the off-by-slash (the alias's directory named like the location, renamed, and unguessable), the fixed and slashless aliases, root, and a single-page app's fallback |
| [http-auth](http-auth/) | `auth.login` (Basic, Digest, and NTLM accounts) | Apache httpd 2.4 with Digest and Basic in front of a page with a reflected parameter, and the same page doing NTLM with pyspnego as the acceptor, one handshake per connection, as IIS does |
| [passkey](passkey/) | `auth.login` (passkey accounts), `yawast auth passkey register` | Gitea 1.24 with passkey sign-in and security keys, at localhost |
| [inbox](inbox/) | `auth.login` (emailed codes; the inbox over IMAP and POP3) | GreenMail as the mailbox, and Ghost 6 emailing its staff sign-in verification code |
| [mailheader](mailheader/) | `inject.email-header` | a PHP contact form using `mail()` (vulnerable) and validated, and WordPress with Contact Form 7, mail to Mailpit |
| [oauth](oauth/) | `auth.oauth` | Keycloak with strict, wildcard, and any-redirect clients, and Grafana, Gitea, and oauth2-proxy signing in through them |
| [register](register/) | `auth.login` (registering accounts, TOTP enrollment), `auth.password-reset` | Gitea, BookStack, Redmine, WordPress, Joomla, and Keycloak with sign-up, email confirmation, and strict password rules, their mail read over POP3 from Mailpit's catch-all |
| [oauth2](oauth2/) | `auth.login` (OAuth2 accounts) | Keycloak 26.2 issuing 20-second client credentials tokens, and a Flask API that accepts only its scanner client's, checked against Keycloak's JWKS: signing in, renewal before expiry, client authentication, refusals |
| [nosqli](nosqli/) | `inject.nosqli` | MongoDB 8.0 behind Express (qs), Flask, and PHP, with lookup, login, and `$where` queries in four response styles, from query strings, forms, and JSON bodies, and safe twins |
| [prototype-pollution](prototype-pollution/) | `inject.prototype-pollution` | jquery-deparam 0.5.1 (CVE-2021-20087, vulnerable) and 0.5.3, URLSearchParams, and a page with no parser |
| [put](put/) | `http.put` | nginx `dav_methods` on `/uploads/`, Apache `mod_dav` on `/webdav/`, and Tomcat 11 with `readonly=false` (writable); the first two behind a password, all three as shipped; and two Express apps that answer PUT without storing (201, and the body echoed) |
| [react2shell](react2shell/) | `apps.react2shell` (CVE-2025-55182) | Next.js 16.0.6, 15.5.6 (vulnerable); 16.0.7, 15.5.7 (first fixes); 16.5.0; a Pages Router app on 16.0.6 (not affected) |
| [apache-proxy](apache-proxy/) | `apps.apache.proxy-ssrf` | Apache httpd 2.4.48 reverse-proxying the whole site and one prefix (CVE-2021-40438), 2.4.49 (fixed), and 2.4.48 without mod_proxy, in front of a small backend; checks visitors' pages stay correct after scans |
| [apache-traversal](apache-traversal/) | `apps.apache.traversal` | Apache httpd 2.4.49 (CVE-2021-41773) and 2.4.50 (CVE-2021-42013) with the root directory allowed, with and without mod_cgi; 2.4.49 as shipped; 2.4.51 (fixed) |
| [csrf](csrf/) | `http.csrf.validation` | Django's CsrfViewMiddleware and Flask-WTF's CSRFProtect, for forms and for JSON APIs called with an `X-CSRFToken` header (protected), and the same exempted (not) |
| [urls](urls/) | `http.cors`, `http.urls` | CORS in Express's `cors` package, Flask-CORS, and nginx (reflected, `null`, prefix, suffix, and unanchored matches, subdomains, an optional scheme, and exact lists), over HTTP and HTTPS; sessions in URLs from PHP's `session.use_trans_sid` and Tomcat's URL rewriting, and cookie-only twins; PHP sign-in forms (GET, no method, POST, and a redirect with the password in the URL) and links with an API key, an email address, and a reset token |
| [redos](redos/) | `inject.redos` | The same backtracking pattern on Node, Python, Ruby 3.1 and 3.2, Java, PHP, and Go; email, name, phone, and quoted-text patterns on Express, with linear twins; FastAPI with python-multipart 0.0.6 (CVE-2024-24762) and 0.0.7; Rails 7.0.4 on Ruby 3.1 (CVE-2023-22795) and 3.2; Express 4.15.4 on Node 8.11 (CVE-2017-16119) |
| [graphql](graphql/) | `http.graphql` | Apollo Server 5 (production, with `hideSchemaDetailsFromClientErrors`, and development with batching), GraphQL Yoga 5 (defaults, and with its CSRF plugin), express-graphql 0.12, graphene-django 3 (with and without `csrf_exempt`, and its batch view), and Strawberry, with one schema |
| [csti](csti/) | `inject.csti` | AngularJS 1.8.3 and 1.5.8, Vue 2.7 and 3.5 compiling the page's HTML (vulnerable); `ng-non-bindable`, outside `ng-app`, `v-pre`, and no framework (not) |
| [sqli](sqli/) | `inject.sqli` | MySQL 8.4, MariaDB 11.4, PostgreSQL 17, SQL Server 2022, Oracle 23ai Free, and SQLite, each with ten query contexts (numbers, strings, LIKE, parentheses, functions, IN, ORDER BY, LIMIT, INSERT) in five response styles (errors shown, errors in JSON, generic errors, blind, and parameterized twins), and form, JSON, cookie, and header inputs |
| [ssh](ssh/) | `yawast ssh` | Current OpenSSH (Alpine), Debian 12's and Ubuntu 22.04's packages, OpenSSH 9.3p1 built from source with an old-client configuration, Dropbear, and an Erlang/OTP 27.3.2 daemon |
| [soap](soap/) | `discovery.wsdl` with the injection checks, `http.soap-action` | PHP's SoapServer and Python's spyne (document/literal), each with an injectable operation and a safe twin; Apache CXF, which refuses a SOAPAction that doesn't match the body |
| [spring4shell](spring4shell/) | `apps.spring4shell` (CVE-2022-22965) | Spring 5.3.17 WAR on Tomcat 9.0.60, JDK 11 (vulnerable); with Spring 5.3.18; with Tomcat 9.0.62; on JDK 8; as a Spring Boot 2.6.5 JAR |

To run one:

```sh
docker compose -f test/labs/spring4shell/compose.yaml up -d --build
python3 test/labs/spring4shell/probe.py        # the check's probes, and the verdict per service
yawast scan http://127.0.0.1:8201/ --checks recon.root,discovery.crawl,apps.spring4shell
docker compose -f test/labs/spring4shell/compose.yaml down
```

`probe.py` sends the same requests as the check (or, where the result can
only be read inside the browser, runs yawast's check) and exits non-zero if
any service's verdict differs from what the lab expects, so it doubles as a
regression test when a check's probes change, or when new versions are added
to a lab.
