# Vulnerability labs

Real, vulnerable software in Docker, for researching and re-validating the
checks that report a CVE or confirm a flaw in a browser. yawast reports a CVE only when it can show the flaw
is exploitable, without exploiting it; each lab holds vulnerable and fixed
versions (and look-alikes that aren't exploitable) so a check's probes can be
measured against the real thing, not a description of it. xenon then
simulates the behavior the check relies on, for the integration suite.

Every service binds to 127.0.0.1 only. These images are vulnerable: don't
expose them.

CI (`.github/workflows/tls-labs.yml`) runs only the TLS labs. The rest are
run by hand: `docker compose up -d` in the lab, then its `validate.py`
with yawast's path.

| Lab | Check | Services |
|---|---|---|
| [artifactory](artifactory/) | `apps.artifactory` | JFrog Artifactory OSS 7.133.10, 7.133.27 (CVE-2026-42018 anonymous token; CVE-2026-42016 and CVE-2026-82329 by version) and 7.133.29, on PostgreSQL; checked by `validate.py`, one server at a time |
| [crushftp](crushftp/) | `apps.crushftp` | CrushFTP 11.3.0 (CVE-2025-31161's AWS4 header, proven at intrusive), 11.3.3 (CVE-2025-54309 by build date) and 11.5.5, VulnCheck's images; checked by `validate.py` |
| [el](el/) | `inject.ssti` (`inject.el`) | SpEL (expression and `#{}` template), Jakarta EL, OGNL (expression and Struts-style `%{}`), MVEL, and JEXL in a Spring Boot app, with results shown, only exceptions shown, generic errors, blind, and safe |
| [fortiweb](fortiweb/) | `apps.fortiweb` | Fortinet FortiWeb 7.6.3 (CVE-2025-64446: the API path's ../ to fwbcgi), VulnCheck's image; checked by `validate.py` |
| [goanywhere](goanywhere/) | `apps.goanywhere` | Fortra GoAnywhere MFT 7.8.0 (CVE-2025-10035 by version), VulnCheck's image; checked by `validate.py` |
| [ivanti-vtm](ivanti-vtm/) | `apps.ivanti-vtm` | Ivanti Virtual Traffic Manager 22.7R1 (CVE-2024-7593: the admin wizard with error=1), VulnCheck's image; checked by `validate.py` |
| [papercut](papercut/) | `apps.papercut` | PaperCut MF 22.0.8 (CVE-2023-27350: the setup wizard's last page) and 22.1.1, community images; `setup.py` walks the wizard; checked by `validate.py` |
| [plex](plex/) | `apps.plex` | Plex Media Server 1.43.2 (the Plex2Shell chain: CVE-2026-96652's timeline SSRF, the rest by version) and 1.43.3.10861, with interactsh for `--oob`; checked by `validate.py` |
| [smartermail](smartermail/) | `apps.smartermail` | SmarterMail build 9406 (CVE-2025-52691, CVE-2026-23760, CVE-2026-24423 by build), VulnCheck's image; checked by `validate.py` |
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
| [prototype-pollution-server](prototype-pollution-server/) | `inject.prototype-pollution-server` | An Express API deep-merging JSON bodies with lodash 4.17.4 (CVE-2018-3721) and 4.17.21, on Express 4.21 with cors and 4.17 without; checked by `validate.py`; deep-extend, hoek, merge, extend, merge-deep and assign-deep at their CVEs' releases and fixes; just-extend, node.extend, defaults-deep and merge-options too; lodash.merge, lodash.mergewith, lodash.defaultsdeep, deap, extend2, deeply and nested-object-assign too; setters by path (dot-prop, set-value, object-path, dset, lodash's set) and express-fileupload's nested field names; JSON Pointers (jsonpointer, json-pointer), JSON Patch (fast-json-patch), dotted keys (flat, dot-object), mpath, property-expr, convict, undefsafe |
| [api-access](api-access/) | `auth.api-access`, `http.api-spec` | A JSON API with an OpenAPI description, vulnerable and fixed: a route without its token check, any token or key taken, undocumented sensitive fields, an old version (one without the token); checked by `validate.py` |
| [websocket-auth](websocket-auth/) | `http.websocket`, `auth.sessions` | A site whose page opens three sockets, vulnerable and fixed: a token never checked, a token in the URL, no check at all, a password hash sent, a socket that takes ended sessions; checked by `validate.py` |
| [mcp](mcp/) | `http.mcp`, the injection checks | MCP servers built with the official Python (2.3) and TypeScript (2.5) SDKs, vulnerable and fixed (OAuth metadata, a bearer token, Origin checks), over stateless Streamable HTTP, sessions, and HTTP+SSE, with injectable tools, a poisoned description, ANSI output, and a destructive tool never to call; and a hand-made server with protocol flaws (headers that contradict the body, predictable and undying sessions, sessions taken as authentication, made-up tokens, bad OAuth metadata, a rug pull); checked by `validate.py` |
| [grpc](grpc/) | `http.grpc`, the injection checks | gRPC services built with grpcio and grpc-go, and a gRPC-Web service behind a page that calls it: reflection, cleartext, channelz, an interceptor that checks only unary calls, a made-up token taken, tracebacks in errors, injectable fields, a call learned in the browser and tested without a schema, CORS that echoes any origin; fixed over TLS with every call authenticated (schema from `--grpc-proto`); checked by `validate.py` |
| [jsonrpc](jsonrpc/) | `http.jsonrpc`, the injection checks | geth with admin and debug open and CORS `*`, aria2 without a secret, Transmission without a password, each beside a safe configuration; a JSON-RPC app with an OpenRPC document, injectable methods, a token check that takes any token, tracebacks in errors, batches beside a sign-in method, and a page calling an undocumented method; checked by `validate.py` |
| [mtls](mtls/) | `--client-cert`, `tls.client-cert` | nginx requiring a client certificate (a sign-in and SQL injection behind it, reached by the browser through yawast's proxy), one taking any certificate, a correct optional one, and gRPC over mutual TLS; PEM and PKCS#12; checked by `validate.py` |
| [auth-abuse](auth-abuse/) | `auth.lockout`, `auth.password-reset`, `auth.account-lifecycle`, `auth.login-redirect`, `auth.email-code`, `auth.totp` | A small site with sign-up, sign-in, reset, settings, an emailed code, and an authenticator app, vulnerable and fixed: lockout, reset, and code races, `X-Forwarded-For`, reset email limits, sign-up enumeration and case duplicates, unconfirmed sign-in and address changes, markup in emails, redirects after sign-in, unlimited emailed codes; Mailpit as the inbox; checked by `validate.py` |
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
| [smuggling](smuggling/) | `http.smuggling` | HAProxy 2.0.5 in legacy mode (CVE-2019-18277), 2.0.24 (legacy and HTX, CVE-2021-40346, found at dangerous behind a keep-alive server), the latest 2.0, and 3.0, and nginx, in front of gunicorn 19.9 and 22 and Python's `http.server` |
| [ssi](ssi/) | `inject.ssi` | A Flask application reflecting a parameter, directly and behind Apache httpd (mod_include's output filter), nginx (`ssi on`), and Varnish (`do_esi`) |
| [upload](upload/) | `http.upload` | PHP upload handlers (no checks, type checked, extension blocklist, image check, safe) on the official PHP image, Debian's PHP, and a legacy AddHandler and SSI setup; Express with multer; a JSP upload on Tomcat |
| [stored-xss](stored-xss/) | `inject.xss.stored`, `inject.xss` | A Flask application showing how stored XSS happens (same page, another page, a script, a sanitizer, an allowlist, a URL field, a JSON API, moderation), WackoPicko, DVWA, Gogs 0.12.8 (CVE-2022-31038), and MantisBT 2.15.0 (CVE-2018-14504); MantisBT's PATH_INFO XSS (CVE-2018-16514, `reflected.py`) |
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
| [saml](saml/) | `auth.saml` | a SAML identity provider (signxml) and service providers that don't verify the signature, trust the key in KeyInfo, read the first assertion (signature wrapping), read the NameID up to a comment, and take a response twice, and a correct one built with python3-saml; checked by `validate.py` |
| [register](register/) | `auth.login` (registering accounts, TOTP enrollment), `auth.password-reset` | Gitea, BookStack, Redmine, WordPress, Joomla, and Keycloak with sign-up, email confirmation, and strict password rules, their mail read over POP3 from Mailpit's catch-all |
| [oauth2](oauth2/) | `auth.login` (OAuth2 accounts) | Keycloak 26.2 issuing 20-second client credentials tokens, and a Flask API that accepts only its scanner client's, checked against Keycloak's JWKS: signing in, renewal before expiry, client authentication, refusals |
| [nosqli](nosqli/) | `inject.nosqli` | MongoDB 8.0 behind Express (qs), Flask, and PHP, with lookup, login, and `$where` queries in four response styles, from query strings, forms, and JSON bodies, and safe twins |
| [prototype-pollution](prototype-pollution/) | `inject.prototype-pollution` | jquery-deparam 0.5.1 (CVE-2021-20087, vulnerable) and 0.5.3, URLSearchParams, and a page with no parser |
| [put](put/) | `http.put` | nginx `dav_methods` on `/uploads/`, Apache `mod_dav` on `/webdav/`, and Tomcat 11 with `readonly=false` (writable); the first two behind a password, all three as shipped; and two Express apps that answer PUT without storing (201, and the body echoed) |
| [react2shell](react2shell/) | `apps.react2shell` (CVE-2025-55182) | Next.js 16.0.6, 15.5.6 (vulnerable); 16.0.7, 15.5.7 (first fixes); 16.5.0; a Pages Router app on 16.0.6 (not affected) |
| [apache-proxy](apache-proxy/) | `apps.apache.proxy-ssrf` | Apache httpd 2.4.48 reverse-proxying the whole site and one prefix (CVE-2021-40438), 2.4.49 (fixed), and 2.4.48 without mod_proxy, in front of a small backend; checks visitors' pages stay correct after scans |
| [airflow](airflow/) | `apps.airflow` | Apache Airflow 1.10.10 (CVE-2020-11978, CVE-2020-13927: the open experimental API and the example DAG's command injection, proved at `--level dangerous` by a run printing a computed marker) and 1.10.11, ruled out by its version; for `http.flask-session`, 1.10.10 and 1.10.11 (the default key, CVE-2020-17526) and 1.10.15; checked by `validate.py` |
| [druid](druid/) | `apps.druid`, `inject.ssrf` | Apache Druid 0.20.0 (CVE-2021-25646: JavaScript turned on by the sampler's spec, proved by a function computing a product; nothing runs on the system, nothing is stored) and 0.20.1, ruled out by its `/status`; checked by `validate.py`; 0.22.0, and the sampler's `file:` read for the generic `inject.ssrf` (CVE-2021-36749, 0.20.x) |
| [hugegraph](hugegraph/) | `apps.hugegraph` | Apache HugeGraph Server 1.2.0 and 1.7.0 without authentication (CVE-2024-27348: the Gremlin sandbox bypassed by renaming the script's thread, shown by a system property it refused, then allowed) 1.3.0 with authentication (Apache's fix; its default JWT secret, CVE-2024-43441), and 1.7.0 with authentication; checked by `validate.py` |
| [ofbiz](ofbiz/) | `apps.ofbiz` | Apache OFBiz 17.12.01 (XML-RPC deserialization without credentials, CVE-2020-9496), 18.12.09 (the `requirePasswordChange` bypass, CVE-2023-51467, and XML-RPC behind it, CVE-2023-49070), 18.12.10 (the bypass), and 18.12.14 (all four ProgramExport, CVE-2024-38856), with an interactsh-server for `--oob` (URLDNS); checked by `validate.py` |
| [spark](spark/) | `apps.spark` | Apache Spark 3.2.1 with ACLs (CVE-2022-33891: `doAs` command injection, firm from the version, certain with `--oob` or timed sleeps at intrusive), 3.2.1 without ACLs, and 3.2.2, with an interactsh-server; checked by `validate.py` |
| [superset](superset/) | `http.flask-session` | Apache Superset 2.0.1 (its default key) and 4.1.1 (a documented key), CVE-2023-27524, and 2.1.0 with a random key; Flask apps signing sessions with `secret` and a random key; checked by `validate.py` |
| [known-secrets](known-secrets/) | `http.known-secrets` | real Express, Laravel, and Rails apps whose cookies are signed or encrypted with a secret from documentation or a product's example configuration, and twins with random ones; checked by `validate.py` |
| [symfony](symfony/) | `http.symfony-fragment` | the Symfony skeleton with fragments on (a known and a random `APP_SECRET`) and off; checked by `validate.py` |
| [struts](struts/) | `apps.struts` | Apache Struts 2.3.30 (S2-045), the 2.3.34 showcase with action chaining (S2-057), 2.5.25 (S2-061), 2.3.13 (S2-016), 2.3.28 (S2-032), and 2.5.26; checked by `validate.py` |
| [ghostcat](ghostcat/) | `apps.tomcat.ghostcat` | Tomcat 9.0.30 with AJP published (CVE-2020-1938) and 9.0.97 (AJP off, ruled out by version); checked by `validate.py` |
| [php-cgi](php-cgi/) | `apps.php-cgi` | PHP 5.4.1 as CGI (CVE-2012-1823) and PHP 7.4 under mod_php; checked by `validate.py` |
| [spring-cloud-function](spring-cloud-function/) | `apps.spring-cloud-function` | a Spring Cloud Function app on 3.2.2 (CVE-2022-22963) and 3.2.3, with an interactsh-server; checked by `validate.py` |
| [nextjs](nextjs/) | `apps.nextjs-middleware` | a Next.js app whose middleware sends visitors to /login, on 15.2.2 (CVE-2025-29927) and 15.2.3; checked by `validate.py` |
| [activemq](activemq/) | `apps.activemq` | ActiveMQ 5.17.3 (CVE-2023-46604) and 6.1.1, taking turns on 61616, with an interactsh-server; checked by `validate.py` |
| [thinkphp](thinkphp/) | `apps.thinkphp` | ThinkPHP 5.0.20 (invokefunction), 5.0.23 (the `_method` override), and 6.0.12; checked by `validate.py` |
| [drupal](drupal/) | `apps.drupal` | Drupal 8.5.0 (CVE-2018-7600) and 8.5.1, installed on first start (standard profile, SQLite); checked by `validate.py` |
| [shiro](shiro/) | `apps.shiro-bypass`, `http.forbidden-bypass` | a Spring Boot app guarded by Shiro 1.5.1 (CVE-2020-1957) and 1.5.2, the same with `/admin/*` guarded on 1.5.2 (CVE-2020-11989), 1.5.3 (CVE-2020-13933), 1.6.0 and 1.7.0 (CVE-2020-17523) and 1.7.1, and vulhub's Shiro 1.0.0 app (CVE-2010-3863); checked by `validate.py` |
| [geoserver](geoserver/) | `apps.geoserver` | GeoServer 2.23.2 (CVE-2024-36401) and 2.25.2; checked by `validate.py` |
| [nacos](nacos/) | `apps.nacos` | Nacos 1.4.0 with authentication on (CVE-2021-29441) and off (both CVE-2021-29442, the Derby console), and 1.4.1; checked by `validate.py` |
| [grafana](grafana/) | `apps.grafana-traversal`, `http.static-traversal` | Grafana 8.2.6 (CVE-2021-43798) and 8.5.4; checked by `validate.py` |
| [jenkins](jenkins/) | `apps.jenkins-cli` | Jenkins 2.441 (CVE-2024-23897) and 2.442; checked by `validate.py` |
| [elasticsearch](elasticsearch/) | `apps.elasticsearch-scripting` | Elasticsearch 1.1.1 (CVE-2014-3120), 1.4.2 (CVE-2015-1427), and 1.6.0, one document each; checked by `validate.py` |
| [apisix](apisix/) | `apps.apisix` | APISIX 2.11.0 with the default Admin API keys (CVE-2020-13945) and with its own, and 2.12.0 (CVE-2022-24112: batch-requests past the Admin API's address rule) and 2.12.1; checked by `validate.py` |
| [metabase](metabase/) | `apps.metabase` | Metabase 0.46.6 (CVE-2023-38646) and 0.46.6.1, set up by `validate.py`, which checks them |
| [php-backdoor](php-backdoor/) | `apps.php-backdoor` | the backdoored PHP 8.1.0-dev build and PHP 8.1; checked by `validate.py` |
| [jetty](jetty/) | `apps.jetty-webinf` | Jetty 9.4.37 (CVE-2021-28164, CVE-2021-34429), 9.4.40 (CVE-2021-34429), and 9.4.43; checked by `validate.py` |
| [node-traversal](node-traversal/) | `apps.node-traversal` | an Express app on Node.js 8.5.0 (CVE-2017-14849) and 8.6.0; checked by `validate.py` |
| [uwsgi](uwsgi/) | `apps.encoded-traversal` | uWSGI's PHP plugin on 2.0.16 (CVE-2018-7490) and 2.0.17; checked by `validate.py` |
| [jboss](jboss/) | `apps.jboss-invoker` | JBoss AS 6.1.0 with its HTTP invoker (CVE-2017-12149, CVE-2015-7501) and without, with an interactsh-server; checked by `validate.py` |
| [flink](flink/) | `apps.flink`, `http.static-traversal` | Flink 1.11.2 (CVE-2020-17519; at intrusive CVE-2020-17518, a marker uploaded to /tmp) and 1.11.3; checked by `validate.py` |
| [sprockets](sprockets/) | `apps.sprockets` | Rails 5.0.7 in development with Sprockets 3.7.1 (CVE-2018-3760) and 3.7.2; checked by `validate.py` |
| [h2-console](h2-console/) | `apps.h2-console` | the H2 web console open to others on 1.4.197, 2.0.204, 2.0.206, and 2.1.210, with an interactsh-server; checked by `validate.py` |
| [spring-security](spring-security/) | `http.forbidden-bypass` | `regexMatchers` guarding `/admin/*` on Spring Security 5.6.3 (CVE-2022-22978) and 5.6.4; checked by `validate.py` |
| [nginx-range](nginx-range/) | `apps.nginx-range` | nginx 1.13.2 (CVE-2017-7529) and 1.13.3 caching a proxied page; checked by `validate.py` |
| [supervisor](supervisor/) | `apps.supervisor` | Supervisor's web interface on 3.3.2 (CVE-2017-11610) and 3.3.3; checked by `validate.py` |
| [glassfish](glassfish/) | `apps.glassfish-traversal` | GlassFish 4.1 (CVE-2017-1000028; its admin listener also on host port 4848) and 5.1; checked by `validate.py` |
| [apisix-dashboard](apisix-dashboard/) | `apps.apisix-dashboard` | APISIX Dashboard 2.9.0 (CVE-2021-45232) and 2.10.1, with etcd; checked by `validate.py` |
| [joomla](joomla/) | `apps.joomla-api` | Joomla 4.2.7 (CVE-2023-23752) and 4.2.8, each installing itself; checked by `validate.py` |
| [weblogic](weblogic/) | `apps.weblogic`, `inject.ssrf` | WebLogic 10.3.6 (CVE-2020-14882, CVE-2017-10271; UDDI Explorer's SSRF, CVE-2014-4210) and 12.2.1.3 (CVE-2020-14882), with an interactsh-server; checked by `validate.py` |
| [langflow](langflow/) | `apps.langflow` | Langflow 1.2.0 (CVE-2025-3248) and 1.3.0, sign-in required; 1.8.1 (CVE-2026-33017: the public flow build runs posted code) and 1.9.0, auto login on; checked by `validate.py` |
| [openfire](openfire/) | `apps.openfire` | Openfire 4.7.4 (CVE-2023-32315) and 4.7.5; checked by `validate.py` |
| [django-redirect](django-redirect/) | `inject.redirect` | Django 2.0.7 (CVE-2018-14574) and 2.0.8 with `CommonMiddleware` and a catch-all pattern; checked by `validate.py` |
| [vite-fs](vite-fs/) | `apps.vite-files` | Vite 6.2.2 (CVE-2025-30208, CVE-2025-32395), 6.2.3 and 6.2.5 (CVE-2025-32395), and 6.2.6; checked by `validate.py`; 6.2.4, and CVE-2025-31125, CVE-2025-31486 |
| [aiohttp](aiohttp/) | `apps.aiohttp-static` | an aiohttp app with a `follow_symlinks` static route on 3.9.1 (CVE-2024-23334) and 3.9.2; checked by `validate.py` |
| [nexus](nexus/) | `apps.nexus-traversal` | Nexus Repository 3.68.0 (CVE-2024-4956) and 3.69.0; checked by `validate.py` |
| [teamcity](teamcity/) | `apps.teamcity`, `http.forbidden-bypass` | TeamCity 2023.11.3 (CVE-2024-27198, CVE-2024-27199) and 2023.11.4, and 2023.05.3 (CVE-2023-42793 too) and 2023.05.4 (the official images' license agreement accepted by `validate.py`); checked by `validate.py` |
| [ofbiz-programexport](ofbiz-programexport/) | `apps.ofbiz-programexport` | OFBiz 18.12.12, 18.12.13, 18.12.14 (CVE-2024-38856, standing for CVE-2024-32113 and CVE-2024-36104 on the first two) and 18.12.15; checked by `validate.py` |
| [activemq-api](activemq-api/) | `apps.activemq-api` | ActiveMQ Classic 6.1.1 (CVE-2024-32114) and 6.1.2; checked by `validate.py` |
| [metabase-geojson](metabase-geojson/) | `apps.metabase` | Metabase 0.40.4 (CVE-2021-41277) and 0.40.5; checked by `validate.py` |
| [appweb](appweb/) | `apps.digest-bypass` | Appweb 7.0.1 with digest (CVE-2018-8715) and with basic authentication; checked by `validate.py` |
| [influxdb](influxdb/) | `apps.influxdb` | InfluxDB 1.6.6 (CVE-2019-20933) and 1.7.6 with authentication on; checked by `validate.py` |
| [gradio](gradio/) | `apps.gradio-files` | Gradio 4.10.0 (CVE-2024-1561, CVE-2023-51449), 4.12.0 (CVE-2024-1561), and 4.13.0; an upload app at 4.19.1 (CVE-2024-1728: a file input takes any path) and 4.19.2; checked by `validate.py` |
| [webmin](webmin/) | `apps.webmin`, `inject.cmdi` | Webmin 1.910 (CVE-2019-15107) and 1.930; checked by `validate.py` |
| [joomla-fields](joomla-fields/) | `apps.joomla-fields`, `inject.sqli` | Joomla 3.7.0 (CVE-2017-8917) and 3.7.1, each installing itself; checked by `validate.py` |
| [drupal7](drupal7/) | `apps.drupalgeddon` | Drupal 7.31 (CVE-2014-3704) and 7.32, installed on first start; checked by `validate.py` |
| [owncloud](owncloud/) | `apps.owncloud-graphapi`, `apps.owncloud-signed-url` | ownCloud 10.12.1 (CVE-2023-49103, CVE-2023-49105) and 10.13.4; checked by `validate.py` |
| [jetty-concat](jetty-concat/) | `apps.jetty-concat` | Jetty 9.4.40 (CVE-2021-28169) and 9.4.43 with ConcatServlet; checked by `validate.py` |
| [elasticsearch-plugin](elasticsearch-plugin/) | `apps.elasticsearch-plugin`, `http.static-traversal` | Elasticsearch 1.4.4 (CVE-2015-3337) and 1.6.0 with the head site plugin; checked by `validate.py` |
| [spring-jetty](spring-jetty/) | `apps.spring-jetty-traversal`, `http.static-traversal` | Spring Boot on Jetty with Spring Framework 6.1.5 (CVE-2025-41242) and 6.2.10; checked by `validate.py` |
| [rails-accept](rails-accept/) | `apps.rails` | Rails 5.2.2 rendering a file with `render file:` (vulhub's app; CVE-2019-5418) and 5.2.2.1; checked by `validate.py` |
| [geoserver-ssrf](geoserver-ssrf/) | `inject.ssrf` | GeoServer 2.19.1 (CVE-2021-40822: TestWfsPost fetches URLs on its own host, any port) and 2.22.1; from the root, the form given by the product catalog; checked by `validate.py` |
| [yapi-nosqli](yapi-nosqli/) | `inject.nosqli` | YApi 1.10.2 (its token lookups take a JSON object as a MongoDB query; QVD-2022-44046, no CVE) and 1.12.0; from the root, the request given by the product catalog; checked by `validate.py` |
| [express-render](express-render/) | `inject.ssti` | Express rendering pages with the query string as their data: EJS 3.1.6 (CVE-2022-29078) and Pug 3.0.0 (CVE-2021-21353), and their fixes; checked by `validate.py` |
| [casdoor](casdoor/) | `inject.sqli` | Casdoor 1.13.0 (CVE-2022-24124: the organization list's field) and 1.14.0; checked by `validate.py` |
| [sonarqube](sonarqube/) | `apps.sonarqube` | SonarQube 8.4.2 (CVE-2020-27986: settings without credentials) and 8.6.0; checked by `validate.py` |
| [icingaweb2](icingaweb2/) | `apps.icingaweb2` | Icinga Web 2 2.9.5 (CVE-2022-24716: the library route reads any file) and 2.9.6; checked by `validate.py` |
| [gitblit](gitblit/) | `http.static-traversal` | Gitblit 1.9.3 (CVE-2022-31268: `/<directory>//../WEB-INF/web.xml`) and 1.10.0, over HTTPS; checked by `validate.py` |
| [wordpress-plugins](wordpress-plugins/) | `inject.sqli`, `discovery.product-endpoints` | Nine WordPress plugins with unauthenticated SQL injection (Documentor, RSVPMaker, Simple Link Directory, Web Directory Free, Personal Dictionary, WP Hotel Booking, Ubigeo de Perú, Page View Count, Asgaros Forum), vulnerable and fixed releases on two sites; checked by `validate.py` |
| [cockpit](cockpit/) | `apps.cockpit` | Cockpit CMS 0.11.0 (CVE-2020-35847: MongoLite's `$func` through the password reset) and 0.11.2; checked by `validate.py` |
| [ollama](ollama/) | `apps.ollama` | Ollama 0.5.4 (CVE-2024-39719: `/api/create` tells which files exist) and 0.5.5; checked by `validate.py` |
| [streamlit](streamlit/) | `http.static-traversal` | Streamlit 1.11.0 (CVE-2022-35918: a custom component's files climb out) and 1.11.1; checked by `validate.py` (needs Chrome) |
| [node-red](node-red/) | `http.static-traversal` | Node-RED with node-red-dashboard 2.26.1 (CVE-2021-3223: `/ui_base/` and `..%2f`) and 2.26.2; checked by `validate.py` |
| [jellyfin](jellyfin/) | `inject.ssrf` | Jellyfin 10.7.2 (CVE-2021-29490: `/Images/Remote` fetches any URL) and 10.7.3; checked by `validate.py` |
| [glpi](glpi/) | `apps.glpi` | GLPI 10.0.2 (CVE-2022-35914: htmLawed's test page calls any hook) and 10.0.3; checked by `validate.py` |
| [zabbix-setup](zabbix-setup/) | `apps.zabbix-setup` | Zabbix 5.4.8 (CVE-2022-23134: setup.php after installation) and 5.4.9, each with its MySQL and server; checked by `validate.py` |
| [ray](ray/) | `inject.cmdi`, `http.static-traversal`, `apps.ray` | Ray 2.6.3 (CVE-2023-6019: the CPU profiler's format in a shell; CVE-2023-6020: `/static/` follows `../`; CVE-2023-6021: the log API reads `../`; CVE-2023-48022: the Jobs API without credentials, on both) and 2.8.1; checked by `validate.py` |
| [gocd](gocd/) | `inject.path-traversal` | GoCD 21.2.0 (CVE-2021-43287: the business continuity add-on's `pluginName` follows `../`) and 21.3.0; checked by `validate.py` |
| [h2o](h2o/) | `apps.h2o` | H2O-3 3.40.0.4 (CVE-2023-6038: `/etc/passwd` imported and read; CVE-2024-5550: Typeahead lists files) and 3.46.0.7 (CVE-2024-5550 only); checked by `validate.py` |
| [wso2](wso2/) | `apps.wso2` | WSO2 Identity Server 5.11.0 (CVE-2022-29464: the upload's field name climbs into a web application) and 7.0.0; checked by `validate.py` |
| [gitlab](gitlab/) | `apps.gitlab` | GitLab CE 13.10.2 (CVE-2021-22205: ExifTool runs a DjVu annotation's Perl, shown with `sleep`) and 13.10.3; checked by `validate.py` |
| [nextchat](nextchat/) | `apps.nextchat` | NextChat 2.11.2 (CVE-2023-49785: `/api/cors/` fetches any URL) and 2.12.3; checked by `validate.py` |
| [lobechat](lobechat/) | `apps.lobechat` | LobeChat 0.150.5 (CVE-2024-32964: `/api/proxy` fetches localhost), 0.150.6 and 1.19.12 (CVE-2024-47066: `0.0.0.0` gets past the fix), and 1.19.13; checked by `validate.py` |
| [gotenberg](gotenberg/) | `apps.gotenberg` | Gotenberg 8.30.1 (CVE-2026-40281: a metadata value's newline adds an ExifTool argument) and 8.31.0; checked by `validate.py` |
| [opentsdb](opentsdb/) | `apps.opentsdb` | OpenTSDB 2.4.0 (CVE-2020-35476, CVE-2023-25826: graph parameters in gnuplot), 2.4.1 (CVE-2023-25826) and 2.5.0-RC1; checked by `validate.py` |
| [ntopng](ntopng/) | `apps.ntopng` | ntopng 4.2 (CVE-2021-28073: a .css request past the login, cut at 255 bytes) and the current release; checked by `validate.py` |
| [gitlab-files](gitlab-files/) | `apps.gitlab` | GitLab CE 19.3.1 (CVE-2026-85706: the Files API through `/repository/%66iles/` opens a local path) and 19.3.2; checked by `validate.py` |
| [apache-cxf](apache-cxf/) | `discovery.wsdl`, `inject.xxe` | Apache CXF 3.5.4 (CVE-2022-46364: an XOP include's href fetched) and 3.5.5; checked by `validate.py` |
| [struts-upload](struts-upload/) | `apps.struts-upload` | Struts 2.5.32 (S2-066, S2-067), 2.5.33 and 6.4.0 (S2-067: the old upload interceptor); checked by `validate.py` |
| [coldfusion](coldfusion/) | `apps.coldfusion` | ColdFusion 2021 Update 5 (CVE-2023-26360: `_cfclient` includes a file) and Update 6; checked by `validate.py` |
| [rocketchat](rocketchat/) | `apps.rocketchat` | Rocket.Chat 3.12.1 (CVE-2021-22911: getPasswordPolicy takes a MongoDB operator) and 3.13.3; checked by `validate.py` |
| [mini-httpd](mini-httpd/) | `http.static-traversal` | mini_httpd 1.29 (CVE-2018-18778: an empty Host makes the path absolute) and 1.30; checked by `validate.py` |
| [xstream](xstream/) | `inject.deserialization` | XStream 1.4.16 (CVE-2021-29505, with `--oob`) and 1.4.17, with an interactsh-server; checked by `validate.py` |
| [imagemagick](imagemagick/) | `http.upload` | ImageMagick 7.1.0-49 (CVE-2022-44268: a PNG's profile chunk reads a file into the copy) and 7.1.1-0; checked by `validate.py` |
| [spring-data-commons](spring-data-commons/) | `inject.ssti` (`inject.el`) | Spring Data Commons 2.0.5 (CVE-2018-1273: SpEL in a form field's name) and 2.0.6; checked by `validate.py` |
| [spring-data-rest](spring-data-rest/) | `apps.spring-data-rest` | Spring Data REST 2.6.6 (CVE-2017-8046: a JSON Patch path as SpEL) and 2.6.9; checked by `validate.py` |
| [apache-newline](apache-newline/) | `http.upload` | Apache 2.4.10 (CVE-2017-15715: a name ending `.php` and a newline runs) and a current Apache, behind vulhub's upload page; checked by `validate.py` |
| [couchdb](couchdb/) | `apps.couchdb` | CouchDB 2.1.0 (CVE-2017-12635: duplicate roles keys) and 2.1.1; checked by `validate.py` |
| [grafana-sql](grafana-sql/) | `apps.grafana-sql` | Grafana 11.0.0 with DuckDB (CVE-2024-9264: SQL expressions read files) and 11.0.6; checked by `validate.py` |
| [nexus-jexl](nexus-jexl/) | `apps.nexus-jexl` | Nexus Repository 3.14.0 (CVE-2019-7238: the content selector preview runs JEXL) and 3.15.0, one component stored; checked by `validate.py` |
| [gitlist](gitlist/) | `apps.gitlist` | GitList 0.6.0 (CVE-2018-1000533: the search query as a git grep option) and 1.0.0; checked by `validate.py` |
| [image-processors](image-processors/) | `http.upload` | ImageMagick 6.9.2-10 (ImageTragick; CVE-2016-3718 with the lab's interactsh-server) and Ghostscript 9.23, 9.25, 9.26 (CVE-2018-16509, CVE-2018-19475, CVE-2019-6116) and 9.56.1 behind an upload page; checked by `validate.py` |
| [php-imap](php-imap/) | `inject.cmdi` | PHP 5.6.38 (CVE-2018-19518: `imap_open`'s rsh takes `-oProxyCommand`) and 8.2, with an interactsh-server; checked by `validate.py` |
| [rails-render](rails-render/) | `inject.path-traversal` | Rails apps rendering the template the query names, on Rails 4.2.5 (CVE-2016-0752) and 4.2.5.1, and a globbing route rendered implicitly, on 4.0.4 (CVE-2014-0130) and 4.0.5; checked by `validate.py` |
| [omi](omi/) | `apps.omi` | Microsoft OMI 1.6.8-0 (CVE-2021-38647, OMIGOD: requests without credentials run as root) and 1.6.8-1; checked by `validate.py` |
| [jenkins-sandbox](jenkins-sandbox/) | `apps.jenkins-sandbox` | Jenkins 2.138 with Script Security 1.48, 1.53 (CVE-2019-1003000, CVE-2019-1003029) and 1.54; checked by `validate.py` |
| [activemq-fileserver](activemq-fileserver/) | `apps.activemq-fileserver` | ActiveMQ 5.11.1 (CVE-2016-3088: the fileserver stores PUT files) and 5.17.3; checked by `validate.py` |
| [geoserver-xxe](geoserver-xxe/) | `inject.xxe` | GeoServer 2.25.2 (CVE-2025-58360: GetMap's SLD body resolves entities) and 2.25.6; checked by `validate.py` |
| [grafana-snapshot](grafana-snapshot/) | `apps.grafana-snapshot` | Grafana 8.1.5 (CVE-2021-39226: `/api/snapshots/:key` without a login) and 8.1.6, one snapshot each (`setup.sh`); checked by `validate.py` |
| [goahead-cgi](goahead-cgi/) | `http.cgi-env` | GoAhead 3.6.4 (CVE-2017-17562: request parameters as the CGI's environment) and 3.6.5, with vulhub's Perl CGI; checked by `validate.py` |
| [geoserver-jiffle](geoserver-jiffle/) | `apps.geoserver-jiffle` | GeoServer 2.17.2 (CVE-2022-24816: Jiffle scripts compiled into Java) and 2.20.4, with WPS; checked by `validate.py` |
| [liferay-jsonws](liferay-jsonws/) | `apps.liferay-jsonws` | Liferay Portal 7.2.0 GA1 (CVE-2020-7961: JSONWS builds any class) and 7.2.1 GA2; checked by `validate.py` |
| [liferay74](liferay74/) | `apps.liferay` | Liferay Portal 7.4.3.18 (CVE-2024-25608 open redirect), 7.4.3.19 and 7.4.3.132 (CVE-2025-4388 and CVE-2025-4576 reflected XSS); checked by `validate.py`, one server at a time |
| [mirth-connect](mirth-connect/) | `apps.mirth-connect` | Mirth Connect 4.4.0 (CVE-2023-43208: XStream before the login check) and 4.4.1; checked by `validate.py` |
| [activemq-jolokia](activemq-jolokia/) | `apps.activemq-jolokia` | ActiveMQ 6.2.2 (CVE-2026-34197: Jolokia's addNetworkConnector) and 6.2.3, with an interactsh-server; checked by `validate.py` |
| [nostromo](nostromo/) | `http.static-traversal` | Nostromo nhttpd 1.9.6 (CVE-2019-16278: `/.%0d./`) and 1.9.6 patched as 1.9.7 fixed it; checked by `validate.py` |
| [litellm](litellm/) | `apps.litellm` | LiteLLM's proxy 1.83.3 (CVE-2026-42208, CVE-2026-42271, CVE-2026-59822), 1.83.7 (CVE-2026-59822) and 1.84.0, with Postgres; checked by `validate.py` |
| [marimo](marimo/) | `apps.marimo` | marimo 0.22.5 (CVE-2026-39987: the terminal WebSocket without the token) and 0.23.0; checked by `validate.py` |
| [wordpress-kev](wordpress-kev/) | `apps.wordpress-file-manager`, `apps.wordpress-social-warfare` | WordPress with File Manager 6.0 and Social Warfare 3.5.2 (CVE-2020-25213, CVE-2019-9978), and their current and fixed releases, with an interactsh-server; checked by `validate.py` |
| [drupal-rest](drupal-rest/) | `apps.drupal-rest` | Drupal 8.6.9 (CVE-2019-6340: REST unserializes link options) and 8.6.10, REST writes enabled; checked by `validate.py` |
| [starlette-badhost](starlette-badhost/) | `http.forbidden-bypass` | A Starlette app gating by request.url's path, on Starlette 1.0.0 (CVE-2026-48710, BadHost) and 1.0.1; checked by `validate.py` |
| [zabbix-saml](zabbix-saml/) | `apps.zabbix-saml` | Zabbix 5.4.8 (CVE-2022-23131: forged saml_data signs in) and 5.4.9, SAML on (`setup.sh`); checked by `validate.py` |
| [gitlab-ci-lint](gitlab-ci-lint/) | `apps.gitlab-ci-lint` | GitLab 13.10.2 (CVE-2021-39935: the CI Lint API without credentials) and 14.3.6, with an interactsh-server; checked by `validate.py` |
| [kestra](kestra/) | `apps.kestra` | Kestra 1.3.20 (CVE-2026-49869: /configs paths skip authentication) and 1.3.21; checked by `validate.py` |
| [metabase-reset](metabase-reset/) | `apps.metabase-reset` | Metabase 0.62.7 (CVE-2026-72898: a reset's user-id key reaches SQL) and 0.62.9; checked by `validate.py` |
| [gpustack](gpustack/) | `apps.gpustack` | GPUStack 2.1.1 (CVE-2026-102895: a loopback header makes the administrator) and 2.2.0; checked by `validate.py` |
| [drupal-jsonapi](drupal-jsonapi/) | `apps.drupal-jsonapi` | Drupal on PostgreSQL: 11.3.9 (CVE-2026-9082: a JSON:API filter key in the SQL), 11.3.10, 11.4.14 (CVE-2026-154269: filters past access checks) and 11.4.15; checked by `validate.py` |
| [wordpress-template](wordpress-template/) | `apps.wordpress-template` | WordPress 7.1.1 (CVE-2026-87902: pagename climbs out of page-templates) and 7.1.2, Twenty Twelve active; checked by `validate.py` |
| [kibana-timelion](kibana-timelion/) | `apps.kibana-timelion` | Kibana 6.5.4 (CVE-2019-7609, firm) and 6.6.1, each with Elasticsearch 6.8.6; checked by `validate.py` |
| [geoserver-service](geoserver-service/) | `apps.geoserver-service` | GeoServer 2.28.5 (CVE-2026-129243: x/WFS escapes the service rules) and 2.28.6; checked by `validate.py` |
| [jboss-verb](jboss-verb/) | `http.forbidden-bypass` | JBoss's JMX console constrained for GET and POST (CVE-2010-0738: HEAD gets through) and for every method; checked by `validate.py` |
| [jboss-status](jboss-status/) | `discovery.files` | JBoss AS 4.0.5 (CVE-2010-1428: /status open) and AS 6.1; checked by `validate.py` |
| [hfs3](hfs3/) | `apps.hfs` | Rejetto HFS 3.2.0 (CVE-2026-61500: Math.random signs sessions) and 3.2.1; checked by `validate.py` |
| [monai-label](monai-label/) | `apps.monai-label` | MONAI Label 0.8.5 (CVE-2026-133968: upload names keep ../) and 0.8.6; checked by `validate.py` |
| [joomla-jce](joomla-jce/) | `apps.joomla-jce` | Joomla 5 with JCE 2.9.99.4 (CVE-2026-48907: administration tasks for anyone) and 2.9.99.5 (`setup.sh`); checked by `validate.py` |
| [mlflow](mlflow/) | `apps.mlflow` | MLflow 2.2.0 (CVE-2023-2780, CVE-2023-1177, CVE-2023-2356: a model version's source names the server's files), 2.3.0 (CVE-2023-2356) and 2.3.1; checked by `validate.py` |
| [kafka-ui](kafka-ui/) | `apps.kafka-ui` | kafka-ui 0.7.1 (CVE-2023-52251: Groovy message filters) and 0.7.2 over a Kafka broker with a seeded topic; checked by `validate.py` |
| [spring-cloud-config](spring-cloud-config/) | `apps.spring-cloud-config` | Spring Cloud Config Server 2.2.1, 2.2.2 (CVE-2020-5410: a name encoded twice) and 2.2.3, the native backend; checked by `validate.py` |
| [solr-replication](solr-replication/) | `apps.solr-replication` | Solr 8.8.1 (CVE-2021-27905: the replication handler fetches any `masterUrl`) and 8.8.2; checked by `validate.py` |
| [unomi](unomi/) | `apps.unomi` | Apache Unomi 1.5.1 (CVE-2020-13942: MVEL in a condition, through `/context.json`) and 1.5.4; checked by `validate.py` |
| [craftcms](craftcms/) | `apps.craftcms` | Craft CMS 4.4.14 (CVE-2023-41892, CVE-2025-32432), 4.4.15 (CVE-2025-32432), 5.5.1.1 (CVE-2025-32432; CVE-2024-56145: options from the query string) and 5.6.17; checked by `validate.py` |
| [solr-xxe](solr-xxe/) | `inject.xxe` | Solr 7.0.1 (CVE-2017-12629: the XML query parser resolves external entities in `q`, a parameter holding XML) and 7.1.0, with interactsh for `--oob`; checked by `validate.py` |
| [static-redirect](static-redirect/) | `inject.redirect` | Directory redirects keeping `//<host>/%2e%2e`: Tomcat 9.0.11 (CVE-2018-11784), serve-static 1.7.1 (CVE-2015-1164), aiohttp 3.7.3 (CVE-2021-21330) and fastify-static 4.2.3 (CVE-2021-22963), each with its fix; checked by `validate.py`; Python 3.10.5's http.server (CVE-2021-28861) and 3.10.6; Koa 2.16.1, 2.16.2 and 2.16.3 (CVE-2025-8129, CVE-2025-62595: a redirect back's Referer) |
| [crlf-servers](crlf-servers/) | `inject.crlf` | Node.js 4.2.6 (CVE-2016-2216), Puma 4.3.1 (CVE-2020-5247) and Gunicorn 19.4.5 (CVE-2018-1000164) and uvicorn 0.11.6 (CVE-2020-7695), each with its fix, running an app that redirects to `?next=`; checked by `validate.py`; WEBrick on Ruby 2.4.3 (CVE-2017-17742) and 2.4.4 |
| [orm-sqli](orm-sqli/) | `inject.sqli` | SQLAlchemy 1.2.17 (CVE-2019-7164, CVE-2019-7548: a plain string to `order_by()` and `group_by()` taken as SQL) and 1.3.0, in a Flask app with sort and group parameters; checked by `validate.py` |
| [lib-cmdi](lib-cmdi/) | `inject.cmdi` | systeminformation 5.3.0 (CVE-2021-21315: `services()`' name, sent as an array, passes its sanitizing) and 5.3.1, in an Express status page; checked by `validate.py` |
| [shellless](shellless/) | `inject.cmdi`, `inject.code`, `inject.ssti` | Flask and Express on Chainguard's shell-less images: code and template injection proved, a shell command built from input reported as one the server can't run; checked by `validate.py` |
| [skywalking-sqli](skywalking-sqli/) | `inject.sqli`, `http.graphql`, `apps.skywalking-sqli` | SkyWalking 6.5.0 and 7.0.0 (CVE-2020-13921, CVE-2020-9483), 8.3.0 (vulhub's 8.3.0-sqli, no CVE) and 8.4.0 on H2: SQL injection through GraphQL arguments and input objects' fields, and the metrics queries' id; checked by `validate.py` |
| [spring-routerfn](spring-routerfn/) | `http.static-traversal` | Spring Framework 6.1.12 (CVE-2024-38816), 6.1.13 (CVE-2024-38819, not reachable) and 6.1.14: RouterFunctions.resources on a directory; checked by `validate.py` |
| [apache-rewrite](apache-rewrite/) | `http.static-traversal` | Apache httpd 2.4.59 (CVE-2024-38475: a rewrite's `%3F` truncation) and 2.4.60; checked by `validate.py` |
| [nocodb](nocodb/) | `http.static-traversal`, `discovery.product-endpoints` | NocoDB 0.106.0 (CVE-2023-35843: `/download/`) and 0.111.0; checked by `validate.py` |
| [flowise](flowise/) | `http.forbidden-bypass`, `discovery.render` | Flowise 1.8.0 (CVE-2024-31621: `/API/v1/`) and 1.8.1; checked by `validate.py` |
| [sinatra](sinatra/) | `http.host-header` | Sinatra 4.0.0 (CVE-2024-21510) and 4.1.0 with `permitted_hosts`; checked by `validate.py` |
| [fastapi-csrf](fastapi-csrf/) | `http.csrf-validation` | a FastAPI shop whose script posts JSON with a session cookie: 0.65.1 (CVE-2021-32677: the JSON read as `text/plain`) and 0.65.2; checked by `validate.py` |
| [flask-cors](flask-cors/) | `http.cors` | Flask-CORS 4.0.1 (CVE-2024-6221: private network access) and 5.0.0; checked by `validate.py` |
| [rack-range](rack-range/) | `http.range-amplification` | Rack 2.2.8 (CVE-2024-26141: overlapping ranges) and 2.2.8.1; checked by `validate.py` |
| [wordpress-sqli](wordpress-sqli/) | `inject.sqli`, `apps.wordpress-fastest-cache`, `apps.wordpress-notificationx`, `discovery.wp-rest`, `discovery.params`, `discovery.product-endpoints` | Paid Memberships Pro 2.9.7 (CVE-2023-23488), LearnPress 4.2.5.7 (CVE-2023-6567) and 4.2.7 (CVE-2024-8522, CVE-2024-8529), WP Fastest Cache 1.2.1 (CVE-2023-6063), NotificationX 2.8.2 (CVE-2024-1698), Secure Copy Content Protection 2.8.1 (CVE-2021-24931), Perfect Survey 1.5.1 (CVE-2021-24762), WooCommerce 5.5.0 (CVE-2021-32790), Simple File List 3.2.7 (CVE-2022-1119), and their fixes; checked by `validate.py` |
| [wordpress-auth-bypass](wordpress-auth-bypass/) | `apps.wordpress-woocommerce-payments`, `apps.wordpress-really-simple-security` | WooCommerce Payments 5.6.1 (CVE-2023-28121) and Really Simple Security 9.1.1 (CVE-2024-10924), and their fixes; checked by `validate.py` |
| [salt-api](salt-api/) | `apps.salt-api` | Salt's REST API 3002 (CVE-2020-25592, CVE-2020-16846) and 3002.1; checked by `validate.py` |
| [adminer-ssrf](adminer-ssrf/) | `apps.adminer-ssrf` | Adminer 4.7.8 (CVE-2021-21311) and 4.7.9, every driver; checked by `validate.py` (needs example.com) |
| [node-static](node-static/) | `http.static-traversal` | st 0.2.4 (CVE-2014-3744), 0.2.5 (an encoded backslash still climbs; no CVE) and 1.2.2; serve 6.4.8 (CVE-2018-3712: a listing of /etc) and 6.4.9; checked by `validate.py` |
| [coldfusion-locale](coldfusion-locale/) | `inject.path-traversal` | ColdFusion 8.0.1 (CVE-2010-2861: `enter.cfm`'s `locale` reads a file, cut at a null byte); from the root, the page given by the product catalog; checked by `validate.py` |
| [nginx-ui](nginx-ui/) | `apps.nginx-ui` | nginx-ui 2.3.2 (CVE-2026-27944) and 2.3.3; checked by `validate.py` |
| [comfyui](comfyui/) | `apps.comfyui-manager` | ComfyUI with ComfyUI-Manager 3.37 (CVE-2025-67303) and 3.39.1; checked by `validate.py` |
| [jimureport](jimureport/) | `apps.jimureport` | JimuReport 1.6.0 (CVE-2023-4450) and 1.6.1, on one MySQL; checked by `validate.py` |
| [n8n](n8n/) | `apps.n8n-form` | n8n 1.65.0 (CVE-2026-21858) and 1.121.0 with a form workflow returning its upload; checked by `validate.py` |
| [minio](minio/) | `apps.minio-bootstrap` | MinIO RELEASE.2023-02-27 as a three-node cluster (CVE-2023-28432) and as a single node; checked by `validate.py` |
| [ofbiz-ssrf](ofbiz-ssrf/) | `apps.ofbiz-ssrf`, `apps.ofbiz-datafile` | OFBiz 18.12.15 (CVE-2024-45507; CVE-2024-45195: viewdatafile through forgotPassword) and 18.12.16, with an interactsh-server for `--oob`; checked by `validate.py` |
| [budibase](budibase/) | `apps.budibase-webhook` | Budibase 3.31.4 (CVE-2026-31816) and 3.31.7; checked by `validate.py` |
| [dataease](dataease/) | `apps.dataease` | DataEase 2.10.3 (CVE-2024-56511, CVE-2025-49001, CVE-2025-32966), 2.10.7 (CVE-2025-49001, CVE-2025-32966: an H2 URL's INIT runs), 2.10.8 (CVE-2025-49001) and 2.10.11; checked by `validate.py` |
| [xwiki](xwiki/) | `apps.xwiki-groovy`, `apps.xwiki-register` | XWiki 15.5.2 (CVE-2024-21650 too, at intrusive), 15.5.3 (CVE-2025-24893, CVE-2024-31982), 15.10.10 (CVE-2025-24893), and 15.10.11, the demo distribution; checked by `validate.py` |
| [solr-auth](solr-auth/) | `apps.solr-pki` | SolrCloud 9.6.1 (CVE-2024-45216) and 9.7.0 with basic authentication; checked by `validate.py` |
| [calibre](calibre/) | `apps.calibre-export` | calibre's content server 7.14.0 (CVE-2024-6781) and 7.16.0; checked by `validate.py` |
| [wordpress-kubio](wordpress-kubio/) | `apps.wordpress-kubio` | WordPress with Kubio 2.5.1 (CVE-2025-2294) and 2.5.2; checked by `validate.py` |
| [geoserver-sqli](geoserver-sqli/) | `apps.geoserver-sqli` | GeoServer 2.22.1 (CVE-2023-25157) and 2.22.2 with a PostGIS layer; checked by `validate.py` |
| [druid-kafka](druid-kafka/) | `apps.druid-kafka-jndi` | Druid 25.0.0 (CVE-2023-25194) and 26.0.0 with the Kafka extension, and an interactsh-server for `--oob`; checked by `validate.py` |
| [django-sqli](django-sqli/) | `inject.sqli` | vulhub's Django apps: CVE-2022-34265 on 4.0.5 (found) and 4.0.6, CVE-2021-35042 on 3.2.4 (not found: README.md) and 3.2.5; checked by `validate.py`; CVE-2020-7471 (StringAgg's delimiter, Django 3.0.2, and 3.0.3); jsonfield/: CVE-2022-28346 and CVE-2019-14234 on Django 2.2.3 to 4.2.15 |
| [zabbix-sqli](zabbix-sqli/) | `inject.sqli` | Zabbix's front end 3.0.3 (CVE-2016-10134) and 3.0.4; checked by `validate.py` |
| [cacti-agent](cacti-agent/) | `apps.cacti-remote-agent` | Cacti 1.2.22 (CVE-2022-46169: `remote_agent.php` trusts `X-Forwarded-For`) and 1.2.23; checked by `validate.py` |
| [cacti-sqli](cacti-sqli/) | `inject.sqli` | Cacti 1.2.24 (CVE-2023-39361) and 1.2.25, guest access on, a graph on the tree; checked by `validate.py` |
| [struts-ognl](struts-ognl/) | `inject.el`, `inject.ssti`, `inject.deserialization` | Struts S2-001, S2-007, S2-012, S2-013, S2-048, S2-052, S2-053, and S2-059 (forms at `--level intrusive`); checked by `validate.py` |
| [fastjson](fastjson/) | `inject.deserialization` | fastjson 1.2.24 (autoType), 1.2.45 (the 1.2.47 bypass), and 1.2.83; checked by `validate.py` |
| [phpmyadmin-lfi](phpmyadmin-lfi/) | `inject.path-traversal` | phpMyAdmin 4.8.1 (CVE-2018-12613) and 4.8.2; checked by `validate.py` |
| [mongo-express](mongo-express/) | `apps.mongo-express` | mongo-express 0.53.0 (CVE-2019-10758) and 0.54.0; checked by `validate.py` |
| [spring-oauth](spring-oauth/) | `inject.ssti` | Spring Security OAuth 2.0.8 (CVE-2016-4977) and 2.0.10; checked by `validate.py` |
| [ruby-netftp](ruby-netftp/) | `inject.cmdi` | Ruby 2.4.1 (Net::FTP, CVE-2017-17405) and 2.4.3, with an FTP server; checked by `validate.py` |
| [grafana-redirect](grafana-redirect/) | `apps.grafana-redirect` | Grafana 11.6.0 (CVE-2025-4123) and 11.6.2; checked by `validate.py` |
| [static-traversal](static-traversal/) | `http.static-traversal` | no services: validates the generic check against apache-traversal, aiohttp, uwsgi, node-traversal, nexus, glassfish, and jetty; checked by `validate.py` |
| [jupyter-redirect](jupyter-redirect/) | `inject.redirect` | Jupyter Notebook 6.1.4 (CVE-2020-26215) and 6.1.5; checked by `validate.py` |
| [generic-checks](generic-checks/) | generic checks | no services: validates the generic checks against metabase-geojson, spark, wordpress-kubio, weblogic, and ofbiz (`validate.py`), and finding them and five more from each site's root (`from_root.py`) |
| [spring-cloud-gateway](spring-cloud-gateway/) | `apps.spring-cloud-gateway` | Spring Cloud Gateway 3.1.0 (CVE-2022-22947) and 3.1.1, at `--level dangerous`, its routes checked after; checked by `validate.py` |
| [apache-traversal](apache-traversal/) | `apps.apache.traversal` | Apache httpd 2.4.49 (CVE-2021-41773) and 2.4.50 (CVE-2021-42013) with the root directory allowed, with and without mod_cgi; 2.4.49 as shipped; 2.4.51 (fixed) |
| [csrf](csrf/) | `http.csrf.validation` | Django's CsrfViewMiddleware and Flask-WTF's CSRFProtect, for forms and for JSON APIs called with an `X-CSRFToken` header (protected), and the same exempted (not) |
| [urls](urls/) | `http.cors`, `http.urls` | CORS in Express's `cors` package, Flask-CORS, and nginx (reflected, `null`, prefix, suffix, and unanchored matches, subdomains, an optional scheme, and exact lists), over HTTP and HTTPS; sessions in URLs from PHP's `session.use_trans_sid` and Tomcat's URL rewriting, and cookie-only twins; PHP sign-in forms (GET, no method, POST, and a redirect with the password in the URL) and links with an API key, an email address, and a reset token |
| [redos](redos/) | `inject.redos` | The same backtracking pattern on Node, Python, Ruby 3.1 and 3.2, Java, PHP, and Go; email, name, phone, and quoted-text patterns on Express, with linear twins; FastAPI with python-multipart 0.0.6 (CVE-2024-24762) and 0.0.7; Rails 7.0.4 on Ruby 3.1 (CVE-2023-22795) and 3.2; Express 4.15.4 on Node 8.11 (CVE-2017-16119); Rack 3.0.9 (CVE-2024-25126: a form's Content-Type) and 2.2.6.3 (CVE-2023-27539: Accept-Encoding), with their fixes; Rails 7.1.3 (CVE-2024-26142: Accept) and Rack 2.2.6 (CVE-2022-44570: Range), with their fixes; Rails 7.0.4 (CVE-2023-22792: X-Forwarded-Host with a cookie domain: :all, at dangerous) and 7.0.4.1; Bottle on Python 3.12.5 (CVE-2024-7592) and Tornado 6.4.1 (CVE-2024-52804): Cookie; Rack 3.0.9 Forwarded (CVE-2024-26146); Rails 7.1.4 (CVE-2024-47887: token authentication; CVE-2024-41128: the query string) and 7.1.4.1 |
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
