---
layout: doc
title: Scanning websites
permalink: /web/
description: What yawast scan tests on a website, and how to point it at JavaScript apps and signed-in areas.
lede: "`yawast scan` crawls a site, tests what it finds, and checks the server, its TLS, and its domain along the way."
---

```sh
yawast scan https://staging.example.com
```

## What it does

1. **Resolves the target.** It follows redirects from HTTP to HTTPS and between `www` and the bare domain, keeping the target's path. A redirect to another host, even on the same domain (an identity provider at `login.example.com`), is noted in the report but not followed: scan that host as a target of its own.
2. **Discovers.** A parallel crawler starts from the target, `robots.txt`, and sitemaps, and collects pages, forms, and parameters, including identifiers in paths (`/item/42`). Cookies and headers become inputs too where pages read them: the site's own cookies, headers its responses name in `Vary`, and `X-Forwarded-For`, `Referer`, `User-Agent`, and `Accept-Language`.
   - Client-rendered applications are loaded in headless Chrome, so their routes, forms, and API calls are found too.
   - APIs described by an OpenAPI (Swagger) document, a GraphQL schema that answers introspection, or a SOAP service's WSDL (found on the site, or asked for with `?wsdl`), are added from their descriptions, so the injection checks test them even when no page calls them. Descriptions in files can be given with `--openapi`, `--graphql-schema`, and `--wsdl`. SOAP operations that don't look like reads (Get..., Find..., Search...), and POST, PUT, and PATCH operations, are tested at `--level intrusive`. Operations that look destructive (DELETE, and anything named like deleting, paying, or changing a password) are left out, as are GraphQL mutations; see [requests yawast leaves alone](/usage/#requests-yawast-leaves-alone).
   - JSON-RPC services (the target, common paths, `--jsonrpc`, and the calls the site's pages make) add their methods' parameters; see [JSON-RPC services](#json-rpc-services).
   - gRPC services (the target, `--grpc`, and gRPC-Web services the site's pages call) add their methods' fields; see [gRPC services](#grpc-services).
   - MCP servers (at the usual paths, crawled URLs, or `--mcp`) add their tools' and prompts' arguments; see [MCP servers](#mcp-servers).
   - A target with a path (`https://example.com/app/`) is scanned as that application: the crawl stays under `/app/`, and known files are looked for in `/app/` as well as at the root. Scan the root to crawl the whole site.
   - Opt-in checks add yawast's wordlists (about 35,000 names) and backup-file guesses.
   - Sites that answer every path with a success page ("soft 404s") are handled: responses are compared with the site's not-found page, allowing for what changes per request (the name, suggestions for it).
3. **Identifies the stack.** Headers, cookies, page markers, and error messages say what the site runs. yawast skips probes that cannot apply to it, and notes each skip.
4. **Tests.** It runs passive checks on everything collected, and active checks at the level you allow.

## What it finds

- **Injection:** SQL injection (error, boolean, time-based, out of band, and second-order: a value stored safely that breaks another page's SQL; on MySQL, MariaDB, PostgreSQL, SQL Server, Oracle, and SQLite, validated against the real databases), NoSQL injection (MongoDB query operators, login bypass, and `$where` JavaScript), reflected XSS, stored XSS (at `--level intrusive`: input shown later, on the same page or another, including after a preview step, to another account you give the scan, or by a page's script), CSS injection, link manipulation and form action hijacking (input that HTML encoding doesn't stop), command injection, path traversal, server-side template injection, expression language injection (SpEL, OGNL, Jakarta EL, MVEL), server-side request forgery (in band: the target's own pages, directly and through the loopback address with filter bypasses, an outside page, file: URLs, a closed port's connection error; and out of band, in inputs and in the headers servers fetch or look up, such as Referer and X-Forwarded-For), cloud metadata reachable through the site (AWS IMDSv1, Alibaba, DigitalOcean, OpenStack, Oracle; the address written other ways past filters; through inputs, an open proxy, or Host routing), open proxies (absolute URLs and CONNECT), routing-based SSRF through the Host header, httpoxy, SQL statements the site's own forms and links send, code injection (eval in PHP, Node.js, Python, Ruby, and Perl, and blind out of band), remote file inclusion (PHP including a URL), server-side and edge side include injection (SSI parsed by Apache httpd or nginx, ESI by a cache), CRLF injection, Host header injection, XML external entities (XXE, in-band, error-based, and out of band), XPath, XInclude, XSLT, and XML injection, open redirects (in parameters, and in the path, as Django's `CommonMiddleware` allowed, CVE-2018-14574), client-side template injection (AngularJS and Vue, confirmed in the browser), and DOM-based XSS, including through web messages a page doesn't check the sender of, and URL data written to cookies, Web Storage, a WebSocket's host, or document.domain; and client-side prototype pollution (confirmed in the browser). DOM XSS is found by static analysis, with confirmation in a browser as an opt-in check.
- **Configuration:** a security.txt file, HTTPS use (plain HTTP served without a redirect), security headers (including weak HSTS and cross-origin isolation), cookies (including prefixes, domains, duplicates, and passwords kept in them), CSRF tokens (missing, and, at `--level intrusive`, not checked by the server, in forms and in the headers of the requests a JavaScript app sends), HTTP request smuggling and pause-based desync (at `--level intrusive`, by timing only; client-side desync at `--level dangerous`), HTTP/2 the server accepts without offering it, web cache poisoning and web cache deception (a cache storing a visitor's page under a static-looking URL), file uploads (at `--level intrusive`: anonymous uploads the site serves, HTML and SVG served inline, and server pages it runs, proved with files that hold only a comment), CORS, cross-site WebSocket hijacking (sockets another site's page can open with the visitor's cookies; found in scripts, in the browser, and for socket.io, SignalR, ActionCable, Phoenix, SockJS, STOMP, and GraphQL clients), Content-Security-Policy weaknesses (not just whether there is one), and HTTP methods.
- **Exposure:** files read through a static directory's encoded climb (`../` as written, encoded, and double-encoded: Apache httpd 2.4.49 and 2.4.50, aiohttp, uWSGI, and others), Git and Mercurial repositories, `.env` files, credential files and private keys, secrets in pages and scripts, published source maps, published API descriptions (OpenAPI, Swagger), GraphQL introspection, backups, `.DS_Store` files, directory listings, `phpinfo()` pages, detailed error messages, internal IP addresses, payment card numbers in pages (Luhn-checked, issuer prefixes, masked in the evidence), and pages that send their full URL to other sites.
- **Privacy:** passwords, tokens, card numbers, health information, and other personal data that pages send to analytics, session replay, error reporting, and ad services; see [Data sent to third parties](#data-sent-to-third-parties).
- **Payment pages and compliance:** payment pages (card fields, or a provider's embedded form) loading other sites' scripts without integrity checks, without a script-restricting Content-Security-Policy, or over HTTP, with each page's scripts inventoried; account lockout after repeated wrong passwords (intrusive, with an account the scan registered); card security codes in URLs; and, with `--compliance pci-dss`, every finding framed by the PCI DSS requirements it may violate (see [Compliance](/compliance/)).
- **Software:** outdated or unsupported servers, languages, and applications (Jenkins, LTS or weekly; Kibana; Jira; Confluence; Jetty; aiohttp), and JavaScript libraries with known vulnerabilities.
- **Applications:** Tomcat (versions, Manager default credentials, PUT and CGI RCE), WordPress, Rails, ASP.NET, Telerik, Struts, Jira, PHP-FPM (CVE-2019-11043), Next.js and React Server Components (React2Shell, CVE-2025-55182), Vite dev servers exposed to the network (`server.fs` bypassed: CVE-2025-30208, CVE-2025-32395, and others), Spring Framework (Spring4Shell, CVE-2022-22965), Spring Cloud Function (SpEL in the routing header, CVE-2022-22963, with `--oob` or timed at `--level intrusive`), Apache Struts 2 (OGNL injection, S2-045, S2-057, S2-016, S2-032, and S2-061, shown by a computed product), Tomcat's AJP connector (Ghostcat, CVE-2020-1938, reading WEB-INF/web.xml on port 8009), PHP-CGI (CVE-2012-1823, `?-s`), Next.js (the middleware bypass, CVE-2025-29927), Apache ActiveMQ (OpenWire, CVE-2023-46604, firm from the version on port 61616, certain with `--oob`), ThinkPHP 5 (the invokefunction route, CVE-2018-20062, and the `_method` override, shown by `md5`), Drupal 8 (Drupalgeddon2, CVE-2018-7600, a `#post_render` `sprintf`), Apache Shiro (the `..;` and `/./` authentication bypasses, CVE-2020-1957 and CVE-2010-3863), GeoServer (property names evaluated as JXPath, CVE-2024-36401, and OGC filter functions reaching SQL, CVE-2023-25157), Nacos (no authentication, and the `Nacos-Server` user-agent bypass, CVE-2021-29441), Grafana (plugin path traversal, CVE-2021-43798, and a static path's open redirect, CVE-2025-4123), Jenkins (the CLI's `@file` read, CVE-2024-23897, reading a harmless file), Elasticsearch (MVEL scripting, CVE-2014-3120, and the Groovy sandbox escape, CVE-2015-1427, in a search's script field), Apache APISIX (the Admin API's default key, CVE-2020-13945), Metabase (the setup token accepted after setup, CVE-2023-38646, shown by a connection test to port 1), Spring Cloud Gateway (actuator SpEL injection, CVE-2022-22947: a note on the actuator, proved at `--level dangerous` by a route it removes), the PHP 8.1.0-dev backdoor (`User-Agentt`, shown by an echoed marker), Jetty (WEB-INF through encoded dot segments, CVE-2021-28164 and CVE-2021-34429), Node.js 8.5.0 (path traversal through `express.static`, CVE-2017-14849), servers that serve files outside their root through `..%2f` (uWSGI's PHP plugin, CVE-2018-7490), JBoss's HTTP invoker (deserialization without credentials, CVE-2017-12149 and CVE-2015-7501: firm from a harmless object, certain with `--oob`), Rails Sprockets (the live asset server's file read, CVE-2018-3760), Apache Flink (the log handler's file read, CVE-2020-17519), the H2 web console (JDBC URL code execution, CVE-2022-23221 and CVE-2018-10054, shown by an in-memory database computing a product; JNDI, CVE-2021-42392, with `--oob`), nginx (the range filter overflow on cached pages, CVE-2017-7529), Supervisor (XML-RPC method names walking into Python modules, CVE-2017-11610), GlassFish (the admin listener's file read, CVE-2017-1000028), the APISIX Dashboard (its configuration exported without a token, CVE-2021-45232), Oracle WebLogic (the console's authentication bypass, CVE-2020-14882, and wls-wsat's XMLDecoder, CVE-2017-10271, certain with `--oob`), Joomla (its configuration listed by the web services API, CVE-2023-23752), Langflow (code validation running decorators, CVE-2025-3248), Openfire (the admin console reached from `/setup/`, CVE-2023-32315), JetBrains TeamCity (the REST API through a missing page's `jsp` parameter, CVE-2024-27198, and pages behind the login through `/res/../`, CVE-2024-27199), Sonatype Nexus Repository (path traversal, CVE-2024-4956), aiohttp (`follow_symlinks` static routes, CVE-2024-23334), Apache ActiveMQ 6 (Jolokia without credentials, CVE-2024-32114), Metabase (its GeoJSON file read, CVE-2021-41277), Nacos (its Derby console, CVE-2021-29442), Digest authentication passed by a bare user name (Appweb, CVE-2018-8715), Drupal 7 (Drupalgeddon, CVE-2014-3704), Joomla 3.7.0 (`com_fields` SQL injection, CVE-2017-8917), Webmin (the `password_change.cgi` backdoor, CVE-2019-15107), InfluxDB (a JWT signed with an empty secret, CVE-2019-20933), Gradio (file reads, CVE-2024-1561 and CVE-2023-51449), ownCloud (graphapi's `phpinfo()`, CVE-2023-49103, and pre-signed URLs with an empty signing key, CVE-2023-49105), Elasticsearch site plugins (path traversal, CVE-2015-3337), Jetty's ConcatServlet (CVE-2021-28169), Spring Framework on Jetty (path traversal, CVE-2025-41242), Apache Airflow (the open experimental API and the example DAG's command injection, CVE-2020-13927 and CVE-2020-11978, proved at `--level dangerous`), Apache Druid (JavaScript code execution through the indexer's sampler, CVE-2021-25646, proved by a computed product; kafka-clients' JndiLoginModule through it, CVE-2023-25194, with `--oob`), Apache HugeGraph (the Gremlin sandbox bypass, CVE-2024-27348, shown by a system property read; on any version without authentication), and its default JWT secret (CVE-2024-43441), Apache OFBiz (StatsSinceStart fetching any URL, CVE-2024-45507, with `--oob`; the `requirePasswordChange` authentication bypass, CVE-2023-51467, XML-RPC deserialization, CVE-2020-9496 and CVE-2023-49070, confirmed with `--oob` by a URLDNS object, and ProgramExport through webtools' main page, CVE-2024-38856), Apache Spark (`doAs` command injection with ACLs on, CVE-2022-33891: firm from the version, confirmed with `--oob` or timed sleeps at `--level intrusive`), Apache Superset (sessions signed with a known key, CVE-2023-27524, on any version) and Apache Airflow (its default key, CVE-2020-17526), Flask apps whose session key is a known default or placeholder (`http.flask-session`, verified offline from the cookie's signature), cookies signed or encrypted with a known framework secret (`http.known-secrets`: Express's `keyboard cat` and other documented secrets, Laravel `APP_KEY`s and Rails `secret_key_base`s from products' example configuration, verified offline), ASP.NET ViewState MACs made with a published `machineKey` (legacy and 4.5 modes, offline), Symfony fragments signed with a known `APP_SECRET` (`http.symfony-fragment`, naming a controller that doesn't exist, so nothing runs), Log4j (Log4Shell, CVE-2021-44228, out of band), Apache Commons Text (Text4Shell, CVE-2022-42889, out of band), bash in CGI scripts (Shellshock, CVE-2014-6271 and CVE-2014-6278), Apache httpd's Optionsbleed (CVE-2017-9798), sample CGI scripts that print their environment, debug tooling left on (Werkzeug console, Spring Boot Actuator, Symfony profiler, Laravel Ignition, Clockwork, PHP DebugBar, MiniProfiler, Django Debug Toolbar, with whether their stored request records can be read; ChromeLogger and FirePHP logs in headers; framework debug pages), n8n (a form webhook's file read through a JSON body, CVE-2026-21858), Budibase (authorization skipped for a webhook path in the query string, CVE-2026-31816), DataEase (token filter bypasses, CVE-2024-56511 and CVE-2025-49001), nginx-ui (backups without credentials, CVE-2026-27944), ComfyUI-Manager (its configuration readable, CVE-2025-67303), JimuReport (FreeMarker injection, CVE-2023-4450), MinIO (a cluster's environment, CVE-2023-28432, keeping only variable names), XWiki (search pages running Groovy, CVE-2025-24893 and CVE-2024-31982, shown by a printed product), Apache Solr (the PKI authentication bypass, CVE-2024-45216), calibre's content server (any file read, CVE-2024-6781), the Kubio WordPress plugin (file inclusion, CVE-2025-2294), mongo-express (`/checkValid`'s documents reaching `process`, CVE-2019-10758), known exploited flaws of home and small office devices (D-Link routers and NAS, NETGEAR, TP-Link, ASUS, TRENDnet, Tenda, and DrayTek Vigor, on the vendors' own firmware; UniFi OS, Unraid, and VigorConnect), and administration consoles (phpMyAdmin, Adminer, Jenkins, Grafana, Kibana, Solr).
- **Access control:** signed-in pages served without the session, pages one account reaches that the site shows only another (with `--login-user2`), access rules bypassed (a path written another way, including Spring Security's regex matchers, CVE-2022-22978, rewrite headers, loopback client addresses), and the client's address taken from a header anyone can send.
- **Accounts:** password change forms that don't ask for the current password, user enumeration through login forms, and password reset forms for the accounts given with `--username` (reset forms send email, so guessed addresses are never tried), with no username submitted more than four times per kind of form, below common lockout limits; session fixation, sessions still valid after signing out, the password shown back after signing in, pages a redirect to sign in carries anyway, weak JSON Web Tokens (unsigned, signed with a common secret, or never expiring), and servers that accept forged ones (a wrong signature, `alg: none`, a key embedded in the token, or a `kid` path to an empty file).
- **JSON-RPC services:** products whose open RPC gives control (Ethereum clients' admin and debug namespaces, aria2 without a secret, Kodi, Bitcoin Core), published method lists, methods that answer without credentials or with a made-up token, error details, CORS, and batching beside sign-in methods; their methods' parameters are tested for injection ([below](#json-rpc-services)).
- **gRPC services:** server reflection left on, gRPC over cleartext, admin services (channelz, CSDS) open to anyone, methods that answer without credentials (including streaming methods an interceptor skips) or with a made-up token, error details (stack traces, SQL, DebugInfo), and gRPC-Web services that allow any origin; their methods' fields are tested for injection ([below](#grpc-services)).
- **MCP servers:** Model Context Protocol servers that answer without credentials or with a made-up token, take a session for authentication, don't check Origin or their routing headers, hand out predictable session IDs, publish broken OAuth metadata, carry instructions or hidden text in their tool descriptions, return escape sequences, or change their tools mid-scan; their tools' arguments are tested for injection ([below](#mcp-servers)).
- **TLS and DNS:** the site's certificate and TLS configuration ([TLS](/tls/)), and its domain's DNS and mail policies ([DNS](/dns/)).

The [check reference](/checks/) lists every check, and the [rule reference](/rules/) lists every kind of finding.

## Data sent to third parties

At the default level, `privacy.leaks` loads up to 20 pages in the headless browser, types made-up personal, financial, and health data into their fields, and looks for it in everything the pages send to other companies. It looks for the scan's own password, session, and tokens too, and stops any request that carries one before it leaves the browser. The made-up data does reach those services, so point a test site at test accounts where you can. Forms are filled in, not submitted.

**It accepts the site's cookie banner,** as a visitor who presses "Accept all" does, because analytics and other scripts often load only after that. It presses a button only if the button says it accepts, never one that refuses or opens settings, and leaves alone any box with fields to fill in. The `privacy.consent` observation says which banner was accepted, and where. If the scan's notes say the banner couldn't be accepted, whatever waits for consent wasn't tested. Some banners appear only to visitors from certain countries, so run the scan from where your visitors are.

The `privacy.destinations` observation lists every service the pages contacted, with the kinds of data found in what it received. To catch a change, scan on a schedule and [compare with a baseline](/ci/#failing-only-on-new-findings-baselines).

## Out-of-band checks

Some flaws show nothing in the response: a server that fetches a URL it's given and never shows the result, a command that runs but prints nothing, an XML parser that loads external entities silently, a log line that Log4j expands. yawast finds these out of band, through an [interactsh](https://github.com/projectdiscovery/interactsh) server: each payload names a host of its own on that server, and a target that looks the host up or connects to it is reported, however late (a queued job fetching a webhook minutes afterwards is still caught).

Nothing is sent out of band unless you ask:

```sh
yawast scan https://app.example.com --oob public                       # one of ProjectDiscovery's public servers (oast.pro, oast.live, ...)
yawast scan https://app.example.com --oob https://oast.example.com --oob-token '…'   # your own interactsh-server
```

With `--oob public`, the target's lookups go to a server run by a third party, and the payload hosts appear in the target's logs. For a scan whose traffic must stay in-house, run your own [interactsh-server](https://github.com/projectdiscovery/interactsh#interactsh-server). Pass its token in `--oob-token` or `YAWAST_OOB_TOKEN`. When the API is reached by another name than the domain the server answers DNS for (an address, a forwarded port), give that domain with `--oob-domain`. Payload hosts carry random IDs only, never the target's name. After the last check, yawast waits `--oob-wait` (10 seconds by default) for late interactions. The report's `stats.oob` says how many payloads were sent and how many were reached.

The out-of-band checks run at `--level safe`. As with every check, GET parameters are tested at `safe`, and forms and API bodies at `intrusive`:

- **Blind server-side request forgery** (`inject.ssrf`): inputs that hold a URL or a host are given `http://<host>/`, and the bare host where the value had no scheme.
- **Blind command injection** (`inject.cmdi`): `nslookup <host>` after each common shell separator, one host per separator, so a hit names the one that worked.
- **Blind XML external entities** (`inject.xxe`): a general entity, and an external DTD, naming a host.
- **Second-order SQL injection** (`inject.sqli.second-order`, at `--level dangerous` only): SQL that makes the database look up a host, stored through every form and left there. Whatever puts the stored value in SQL later, a page or a nightly job the scan never sees, is reported when its lookup arrives, naming the field. It stores code on the site, so it's for disposable test systems.
- **Blind cross-site scripting** (`inject.xss.blind`, at `--level dangerous` only): a script stored through every form, query, and JSON body, and sent in the headers applications log (User-Agent, Referer, X-Forwarded-For). When someone opens a page that shows it unencoded, such as a support queue or a log viewer the scan can't see, their browser asks the out-of-band server for an image, and the finding names the input and the page. See [below](#blind-cross-site-scripting).
- **SQL injection** (`inject.sqli`): a name lookup from inside the statement, in each database's way (Oracle's UTL_INADDR, PostgreSQL's dblink, SQL Server's UNC paths, MySQL's LOAD_FILE on Windows). Each needs a privilege or a feature the database may not grant, but where one works it finds injection nothing else can, such as a query a background job runs later.
- **Blind code injection** (`inject.code`): in each language and context the check tries (the whole value, single- and double-quoted strings), an expression that only looks a host up, in a form only that language parses. PHP's is `(fn()=>gethostbyname('<host>'))()`, so Perl, which also has `gethostbyname`, runs nothing of it. Python uses `socket.gethostbyname`, Perl `scalar(gethostbyname(...))`, Ruby `Resolv.getaddress`, and Node.js `dns.lookup`. One host per language and context, so a hit names both. This finds code evaluated where nothing shows: no result, no error, no time to measure.
- **Blind template injection** (`inject.ssti`): each engine's way from a template to a lookup, such as Jinja2 through `lipsum.__globals__`, Mako, Tornado, Twig (`map('file_get_contents')`, an HTTP request), Smarty, Nunjucks, EJS, Pug, ERB, FreeMarker, Velocity, Thymeleaf, Pebble, and Razor, with the engines the stack rules out left out. This finds a template rendered where its output never shows, such as an email.
- **Log4Shell** (`apps.log4shell`, CVE-2021-44228): `${jndi:ldap://<host>/…}` in the headers applications log, on a few pages, and in each input where the stack shows Java. The LDAP request gets an empty answer, so no class is ever loaded.
- **Text4Shell** (`apps.text4shell`, CVE-2022-42889): `${url:UTF-8:http://<host>/}` in each input where the stack shows Java. No script lookup is sent.
- **Shellshock** (`apps.shellshock`): with the in-band probes, a lookup in another header finds CGI scripts whose output doesn't show.
- **SSRF through headers**, **open proxies**, **Host routing**, and **httpoxy**: a callback host in Referer and the forwarding headers, in absolute URLs and CONNECT tunnels, in the Host header, and in a Proxy header.

A target that connected to the host (HTTP, LDAP) is reported as certain. One that only looked the host up (DNS) is reported as firm, because a resolver along the way, or a validator checking the name, makes lookups too.

### Blind cross-site scripting

`inject.xss.blind` leaves a live script on the site, which runs in the browser of whoever opens the page that shows it. That's often a member of staff, so use it on test systems, and tell the people who work there.

```sh
yawast scan https://staging.example.com --level dangerous --oob https://oast.example.com --oob-token '…' --oob-wait 1h
```

- **What the script does:** it asks the out-of-band server for one image, and sends the address of the page it ran on, without the query string. It loads no script and reads no cookies or page content. As with any request, the server also sees the visitor's IP address and browser. With `--oob public`, a third party runs that server, so internal page addresses go to them; prefer your own.
- **What's reported:** only a script that ran. The request has to hold a product the script worked out, so a mail gateway that fetches every address in a message isn't a finding.
- **How long it listens:** until the scan ends. Raise `--oob-wait` to give someone time to open the pages, or open them yourself while the scan waits.
- **What stays:** new records (a ticket, a comment) stay, and the check's notes list where they were made. Records that a form edits, such as a profile, keep their text with the script after it, and are put back at the end of the scan, also when you stop it with Ctrl-C.
- **What it doesn't cover:** sign-in, registration, and password forms, script that needs a click, and a value inside a script that encodes quotes but not `</script>`, since trying that could break the page for the people using it. If the application is served over HTTPS, the out-of-band server has to answer HTTPS too, as browsers block the image otherwise.

## Forms a script sends

Some forms never send themselves: a button runs a script, which puts a field's value in a header, a cookie, or a parameter's name. The HTML shows none of that. At `--level intrusive`, `discovery.scripted-forms` opens such pages in headless Chrome, presses the form's button with every request held in the browser, and gives what the script would have sent to the injection checks. Buttons whose words name something destructive aren't pressed. Without Chrome, or with `--render never`, this part is left out.

`discovery.inputs` looks for the cookies and headers an answer depends on, by changing each. At `--level intrusive` it does so for POST forms as well as pages.

## Limits only the client has

A form can limit a quantity to 1 to 10 and still have a server that takes -1. At `--level intrusive`, `logic.client-limits` looks for that: limits the page keeps to and the server doesn't. It learns what each field takes from three places:

- **The page's HTML:** `min`, `max`, `step`, `pattern`, `maxlength`, a list's options, read-only fields, hidden prices, and the attributes ASP.NET, jQuery Validation, and Parsley use.
- **The page's script:** `discovery.form-limits` fills each form in and submits it in headless Chrome, with every request but GETs held in the browser, and finds the values the page refuses to send. The site sees only the page load. Without Chrome, or with `--render never`, this part is left out.
- **An API's description:** an OpenAPI document's ranges, lengths, patterns, and enums, for JSON bodies.

It then sends each form once with values within the limits, and once for each limit with a value just past it (`-1`, `11`, a day too late, an option never offered, a lower price). It tests up to six limits for each form, and makes at most 100 submissions in a scan.

A finding needs more than an answer that looks like success: the value itself, past the limit, has to show on the site afterwards. A server that trims or clamps the value isn't reported, nor is one whose pages never show the field. Severity follows the field: a price or a negative number is medium; a range, a choice, or a read-only field low; a text's length or format informational.

The records it makes hold text starting `yw`, and the report lists the forms it used. A form that edits a record, or an API's `PUT` or `PATCH`, is put back as it was. Sign-in, registration, password, payment, and checkout forms are left alone, so it doesn't show what an order would finally cost.

What the browser learned helps the other checks too: a form whose script refuses the usual test values (a product code, an unusual date) is tested with ones it takes, and the requests its script sends become injection points.

## JavaScript applications

`--render auto` (the default) loads pages in headless Chrome when they need it: an empty framework mount point, or a `<noscript>` asking for JavaScript. yawast then adds the routes and forms they render, and turns the API requests they make into injection points. `--render always` renders every page, and `--render never` turns rendering off.

Products recognized from the site's pages (Zabbix, Cacti, phpMyAdmin, Joomla, Metabase, Apache OFBiz, Oracle WebLogic, Apache Spark, Webmin, and others) also have their known parameterized endpoints, which nothing on the site links to, made injection points: Zabbix's `jsrpc.php`, OFBiz's XML-RPC handler, WebLogic's `wls-wsat` and UDDI search, Metabase's GeoJSON API. The injection checks test them as they test what the crawl finds. And when the target redirects within the site, the page it leads to is taken as one of the site's pages, without the crawl.

## Signing in

To scan what a signed-in user sees:

```sh
YAWAST_LOGIN_PASSWORD='…' yawast scan https://app.example.com --login-user alice@example.com
```

yawast signs in through the browser, so HTML forms and script-driven sign-ins both work, including those that ask for the username first and the password on the next page (or show the password field once the username is entered). It sends the session with every request, and redacts the session and password from the report. `--login-url` names the sign-in page when yawast cannot find it. Passing the password in `YAWAST_LOGIN_PASSWORD` keeps it out of your shell history.

yawast watches the session for the rest of the scan. When it's lost (it expired, or a request ended it), yawast signs in again and retries the request, and the report says how often that happened. If it can't sign in again, the report is marked incomplete rather than passing for a full scan. It recognizes a lost session by redirects to the sign-in page or 401s from pages that worked before, by a cleared session cookie, and by the sign-in form, or the message, that a page of the site shows in place of its own content without the session. For apps that show it differently, tell it how: `--logged-out-match 'session has expired'`, or a page that needs the session with what it shows when signed in, `--login-check-url /account --logged-in-match 'Sign out'`.

Many sites answer one request of a session at a time. So that tests can go on side by side, yawast signs in as the same account a few more times (up to `--concurrency` sessions in all) and gives each test that only reads a session of its own. When signing in again ends the first session, or needs a one-time code, it stays in one; `--concurrency 1` always does.

Signed in, yawast fetches the pages it reached again without any credentials. A page served the same way is reported where most pages beside it turn a visitor without the session away (an access check forgotten on one route), or where it shows your account. With a second account, it also finds what one account reaches that the site shows only the other: an order in the first account's list, or an administrator's menu item. The site's own links are what tell it whose a page is. Make the second account a peer of the first, or one with less access, never an administrator, who may see everything by design.

```sh
YAWAST_LOGIN_PASSWORD='…' YAWAST_LOGIN_PASSWORD2='…' yawast scan https://app.example.com \
  --login-user alice@example.com --login-user2 bob@example.com
```

Signed in, yawast also tests how the application handles sessions, in a session of its own so the scan's is never signed out. It reports **session fixation** (the session ID the browser had before signing in still works after it) and a **session that survives signing out** (it clicks the application's Sign out link or button, then replays the session from before), and the **password kept in browser storage** (`localStorage` or `sessionStorage`, signed in, as it is or encoded). It judges whether a request is signed in on the page signing in led to, or on `--login-check-url` when given.

### Client certificates (mutual TLS)

A site that wants a TLS client certificate gets the one `--client-cert` names: PEM (the certificate, and its key unless `--client-key` names a file of its own), or PKCS#12 (`.p12`, `.pfx`), whose password comes from `--client-cert-password` or `YAWAST_CLIENT_CERT_PASSWORD`. Every request to the target's host carries it, the checks' and the crawler's, gRPC included; `--client-cert-host` adds more hosts (`*.example.com`). It's presented whatever certificate authorities the server names. The headless browser, which can't take one itself, goes through a local proxy that presents it, so signing in and client-rendered pages work too.

```sh
YAWAST_CLIENT_CERT_PASSWORD=... yawast scan https://internal.example.com --client-cert client.p12
yawast scan https://api.example.com --client-cert client.pem --client-key client.key --client-cert-host auth.example.com
```

`tls.client-cert` records whether a site asks for a client certificate, requires it, and which authorities it names, and reports one that takes a self-signed certificate yawast makes up (`tls.client-cert.untrusted-accepted`): the server, or the application behind it, checks that a certificate came, not who issued it. Requests the scan makes "without credentials" leave the certificate out too. Without `--client-cert`, a site that requires one is noted.

### Accounts in a configuration file

The `auth` section of a `--config` file describes each account in one place, with its own sign-in method, lost-session hints, and hosts. Use it for anything the flags can't express: HTTP Basic, an API token, a second account that signs in differently, or credentials kept in files. The first account is the scan's own; a second is the one tried on the first's pages.

```yaml
# yawast.yaml
target: https://app.example.com
auth:
  accounts:
    - name: alice
      form:                                  # the site's sign-in form, through the browser
        user: alice@example.com
        password: {env: ALICE_PASSWORD}      # or ${ALICE_PASSWORD}, or {file: /run/secrets/alice}
        url: /login                          # optional: where the form is
      check:                                 # optional: how to tell the session is lost
        url: /account
        logged-in: Sign out
        logged-out: session has expired
    - name: bob
      form: {user: bob@example.com, password: {env: BOB_PASSWORD}}
```

Each account has one sign-in method, credentials sent with every request, or both:

| Key | Sends |
|---|---|
| `form: {user, password, url, totp, passkey, admin_url}` | Signs in on the site's form in the browser, and sends the session it gets; `totp` enters the authenticator's code when the site asks for one, and `passkey` answers a request for a security key after the password; `admin_url` is the administration's own sign-in page, where it has one apart from the site's (Joomla's `/administrator/`): the scan signs in there too, with the same credentials, and crawls and tests the administration |
| `script: {recording, steps, user, password, totp}` | Replays a sign-in in the browser: a Chrome DevTools Recorder recording, or steps you write, for single sign-on, extra fields, or consent pages |
| `passkey: {credential, user, url}` | Signs in with a passkey in the browser: the site's "sign in with a passkey" button, or its username step and then the passkey |
| `basic: {user, password}` | HTTP Basic credentials |
| `digest: {user, password}` | HTTP Digest credentials, given when the server asks for them (MD5 or SHA-256) |
| `ntlm: {user, password}` | NTLM credentials (`user` may be `DOMAIN\user`), given when the server asks, also when it offers Negotiate, as IIS does |
| `oauth2: {token-url, client-id, client-secret, scope, audience}` | An access token from the client credentials grant, renewed before it expires |
| `command: {run, header, prefix, every, timeout}` | A token a program prints, such as a cloud CLI or your own script, fetched again when it stops working |
| `bearer: <token>` | `Authorization: Bearer <token>` |
| `headers: {Name: <value>}` | Headers such as an API key; they can go along with `form` |
| `cookie: <value>` | A `Cookie` header value |

A secret (a password, token, header value, or cookie) is a string, `{env: NAME}`, `{file: PATH}`, or `{op: "op://Vault/Item/field"}` (read from 1Password). A file's trailing newline is removed, which suits Docker and Kubernetes secrets. Secrets never appear in reports or the trace file. An account's credentials go only to the target's host and the hosts it lists (`hosts: [api.example.com, "*.example.net"]`), never to another site the scan touches. An OAuth2 account (the usual way a service signs in to an API) gets its token with the client credentials grant, and a new one shortly before the old one expires, or when a request shows it no longer works. `scope` is a list or a space-separated string. `audience`, and further form parameters under `params` (such as `resource`), are sent when given. The client authenticates with HTTP Basic, then in the form if the server refuses that (`client-auth: basic` or `body` picks one). Neither the scan's session nor `--header` and `--cookie` go to the token endpoint, and its host needn't be among the account's `hosts`, which only bound where the token goes:

```yaml
auth:
  accounts:
    - name: ci
      oauth2:
        token-url: https://auth.example.com/oauth/token
        client-id: yawast-ci
        client-secret: {env: OAUTH_CLIENT_SECRET}
        scope: [orders:read, orders:write]
        audience: https://api.example.com
```

A `command` account runs a program, given as a list without a shell, and sends what it prints as `Authorization: Bearer <output>`. `header` and `prefix` change that: `header: X-Auth-Token` sends it bare. The output is the token, or a JSON object with `access_token`, `accessToken`, or `token`, and optionally `expires_in` in seconds. yawast runs the program again when a request shows the token no longer works, shortly before an `expires_in` runs out, and every `every` if given. Each run gets `timeout` (default 30s). What the program writes to standard error is never shown, since it may hold secrets. A failure reports only its exit status. The program runs with yawast's environment, so keep secrets in environment variables or the script, not in its arguments, where other users of the machine can see them:

```yaml
auth:
  accounts:
    - name: ci
      command:
        run: [az, account, get-access-token, --resource, "api://orders", --query, accessToken, -o, tsv]
        every: 30m
```

For a site that asks for an authenticator's code after the password, give the account's secret as `totp`: the base32 text the site shows when you set up an authenticator, or the `otpauth://` URI its QR code holds. yawast enters the current code when the page asks for one, whether as one input or a row of one-digit boxes. Sites refuse a code used once, so signing in again within the same 30 seconds waits for the next code. Without `totp`, a site that asks for a code is reported as not signed in, not taken for signed in. A refused code says to check the secret and this machine's clock:

```yaml
auth:
  accounts:
    - name: alice
      form:
        user: alice@example.com
        password: {env: ALICE_PASSWORD}
        totp: {env: ALICE_TOTP_SECRET}
```

The headless browser uses the same credentials as yawast's own requests, so single-page apps render behind them too. It adds the account's headers and token on the account's hosts, holds its cookies, and answers Basic, Digest, and NTLM prompts. A script the page loads from a CDN, or a redirect off the site, gets none of them. `--header` and `--cookie` go only to the target's site in the browser too.

### Email: an inbox for codes and links

Give the scan a mailbox the target sends email to, and it can read what a sign-in needs from it: a code the site emails after the password, or a magic link (or code) that signs in with an email address alone. It can also register accounts of its own.

```yaml
auth:
  inbox:
    address: scan@example.com            # plus-addressing gives scan+<tag>@example.com
    imap: {host: mail.example.com, user: scan@example.com, password: {env: INBOX_PASSWORD}}
    # or pop3: {host: mail.example.com, user: scan@example.com, password: {env: INBOX_PASSWORD}}
    # tls: implicit (993/995, the default), starttls (143/110), or none
    # wait: 2m                            # how long to wait for an email
  accounts:
    - name: alice
      form: {user: scan+alice@example.com, password: {env: ALICE_PASSWORD}}
      # email: alice@example.com          # where the site mails the account, if not its user name
```

When the site asks for a code after the password and the account has no `totp`, yawast waits for an email to the account's address that arrived after the sign-in began, and enters the code in it. A code is a run of 4 to 8 digits, or a short code of capitals and digits, that the email says is a code. It reads IMAP read-only, with `BODY.PEEK`, so nothing is marked read, and POP3 never deletes. The mailbox's password is redacted like any other. A `magic-link` account signs in with its address alone. yawast gives the address to the site's sign-in page (`url`, or one it finds), waits for the email, and follows its link on the target's host. If the page asks for a code instead, it enters the code from the email:

```yaml
    - name: member
      magic-link: {email: scan+member@example.com, url: /signin/}
```

Following the link must start a session, by setting or changing a cookie or bringing a token. An expired link's page isn't taken for signed in. The link signs in as the account, so its token is redacted like a password. When the session is lost, yawast asks for a new link. A magic-link account needs an IMAP or POP3 inbox that receives the account's mail.

#### Registering accounts

With `register`, the scan makes accounts of its own on the site, opt-in, since they remain there:

```yaml
auth:
  inbox: {address: scan@example.com, imap: {host: mail.example.com, user: scan@example.com, password: {env: INBOX_PASSWORD}}}
  register:
    count: 2                    # accounts to make (default 1, at most 5)
    # url: /user/sign_up        # the sign-up page (default: found)
    # invite: true              # by invitation, on a site without sign-up (see below)
    # fields: {company: Lab}    # values for other fields, by name
    # totp: true                # set up an authenticator app on each (see below)
    # totp_url: /settings/2fa   # the page that sets one up (default: found)
```

For each account, yawast takes an address from the inbox (`scan+yw<random>@example.com`, or an interactsh address with `oob: true`) and a random strong password. It finds the sign-up form, at `url` or by the usual paths and the site's "sign up" links, and fills it as a person would:

- the address (twice, if asked), a username, and the password and its confirmation;
- name fields, a required select, a date of birth, and a phone number;
- a required terms box, but never a newsletter box;
- never a honeypot field that a person can't see or reach.

The password fits the form's rules: its input's length limits and pattern, and what the form says ("8-12 characters, letters and numbers only"). The strongest shape comes first, with two of each kind of character. If the site refuses the form, yawast reads the error and tries another password shape, a new address, or a letters-only username.

yawast follows the steps after the form: a second page of fields, a terms page, or a code the site emails. It follows an emailed confirmation link, pressing the page's one button if that's all the page asks. If the page sets or asks for a password, yawast gives it, replacing any suggested one. A sign-up with only an address and no password at all makes an account that signs in by magic link. yawast then signs in with the new account and keeps it only if that works. With no account given, the first one made is the scan's own. The others are added as peers, so `auth.cross-account` has accounts to compare without your making any. A sign-up form with a CAPTCHA isn't attempted, and the scan says so. If a site refuses plus-addresses, the scan says so too: give the inbox an address on a catch-all domain, or use `oob: true`. The report notes each account made, and their passwords are redacted. Some sites make the first account on a new site its administrator: give such a site one first.

##### Accounts made by invitation

On many sites, corporate ones most of all, nobody signs up: an administrator, or another user, invites them. With `invite`, an account you give does that for the scan:

```yaml
auth:
  accounts:
    - name: admin
      role: admin
      form: {user: siteadmin, password: {env: ADMIN_PASSWORD}}
  inbox: {address: scan@example.com, imap: {host: mail.example.com, user: scan@example.com, password: {env: INBOX_PASSWORD}}}
  register:
    count: 2
    invite: true                # the account with role: admin invites
    # invite:
    #   by: carol               # or another account that may
    #   url: /settings/members  # the page that invites (default: found)
    #   role: Viewer            # the role to give (default: an ordinary one)
```

`invite: true` uses the first account with `role: admin`, or the only account you give. The inviter must be one of the scan's accounts and sign in through the browser. For each account, one at a time, yawast signs the inviter in, in a browser of its own, and looks for the form that invites or adds a user. It starts from the page signing in leads to: its "Invite people" and "New user" links and buttons, its menus, its links to users, members, or settings, then the usual paths. It gives the form an address from the inbox, a name and username, and a password if it asks for one, and ticks "send an invitation". `register.fields` answers other fields, by name or by label.

**The accounts are never administrators unless you ask.** If the form's role is an administrator's, an owner's, or a manager's, yawast chooses an ordinary one (a member or user, then a viewer, then an editor). If it can't, it sends nothing and says so: name one with `role`.

The new account is then taken up in another browser, whichever way the site gives it:

- the link it emails, or shows the inviter to pass on: accepted, and a password (and a name) given;
- a password the inviter typed, or a temporary one the site emails or shows, replaced if the first sign-in asks;
- a link for anybody ("Copy invite link"), where that's all the site offers. A link to decline is never opened.

As with sign-up, an account is kept only if it signs in. These accounts are used like any registered ones, by every check below: an invitation's link is tested as an activation link is. The scan itself still signs in as the first account you give. If you already have a link anyone can sign up with, you don't need `invite`: set it as `register.url`.

If yawast doesn't find the form, set `invite.url`. If the site refuses it, the scan says what the site said, or which field it needs.

#### Account activation and deletion

At `--level intrusive`, with `register`, `auth.account-lifecycle` registers one more account, for itself, and tests its life from activation to deletion. Neither the scan's accounts nor anyone else's are touched.

| Finding | What it tried |
|---|---|
| `auth.activation.weak-token` | the activation links' tokens (or codes) emailed to every account the scan registered: a counter, a timestamp, a hash of one, or too few possibilities |
| `auth.activation.reusable` | its activation link opened again in a new browser: still accepted, while the same link with its token changed is refused |
| `auth.activation.login-reusable` | its activation link opened again, signing the account in |
| `auth.initial-password.weak` | a password the site made and emailed: under eight characters, or digits alone |
| `auth.initial-password.reusable` | that password signing in a second time, without asking for a new one |
| `auth.password.emailed` | the confirmation email repeating the password typed into the sign-up form |
| `auth.email-change.no-notification` | its address changed on its settings page to another the inbox reads (giving the current password if asked), and no email telling the old address within 45 seconds |
| `auth.password-change.common-accepted` | its password changed on its settings page (a form with a new password, giving the current one if asked) to one of the most common breached passwords that has each kind of character its password has (`Password1234567!`, say), and the account signing in with it |
| `auth.password-change.sessions-kept` | after its password changed, a session signed in before it still signed in, where the form offered no way to end other sessions |
| `auth.session.end-ineffective` | on its list of sessions (or devices), the others ended with each row's own control, and a session signed in before still signed in |
| `auth.session.end-without-reauth` | a session ended from that list without the password (or a code) asked again |
| `auth.session.kept-after-delete` | a session signed in before the account was deleted, still signed in after it |

After two common passwords at most, the password is changed to a strong one again, and the account keeps whichever it last signed in with. Forms that delete, remove, or close anything are never used for the change. To delete the account, yawast signs in twice. In one browser, it looks for the site's "delete my account" (or close, cancel, deactivate) control. It looks on the page signing in leads to, on the settings pages that page links to, and at the usual paths (`/account`, `/settings`, `/users/edit`, ...). Then it confirms as a person would: it accepts an "are you sure?" dialog, gives the password again, types what it's asked to ("type DELETE", the address, the username), ticks an "I understand" box, and presses the button that confirms. If the site emails a link to confirm the deletion, yawast follows it. The account is deleted when its password no longer signs in. yawast then checks the other session. If the site offers no deletion, or the account still signs in afterwards (a deletion that waits for a grace period), the scan says so, and the account remains on the site. A token comparison needs two accounts' emails: the one this check makes is enough with the default `count: 1`.

#### An administrator's actions on a user

At `--level intrusive`, with `register` and an account given with `role: admin`, `auth.admin-sessions` registers one more account, for itself. It then uses the administrator's account to act on it, and only on it:

```yaml
auth:
  accounts:
    - name: admin
      role: admin
      form: {user: siteadmin, password: {env: ADMIN_PASSWORD}}
  inbox: {...}
  register: {count: 1}
```

| Finding | What it tried |
|---|---|
| `auth.admin.no-session-revoke` | the user's page in the administration has no control that ends the user's sessions (tentative) |
| `auth.admin.session-revoke-ineffective` | that control ("Revoke sessions", "Log out everywhere") pressed, and the user's session still signed in |
| `auth.admin.sets-user-password` | the user's page, or its edit page, has a field where the administrator chooses the user's password (shown, or behind a "Set password" button; nothing is submitted) |
| `auth.session.kept-after-disable` | the user disabled (locked, deactivated, suspended, blocked, sign-in prohibited) or, with no way to disable it, deleted; it no longer signs in, but a session from before is still signed in |

yawast signs the new account in, then signs the administrator in, in a browser of its own. It finds the user in the administration: on the area the crawl found, at the usual user lists (`/admin/users`, `/-/admin/users`, `/users`, `/settings/users`, `wp-admin/users.php`, Joomla's, Mattermost's, Wiki.js's, ...), and through their "Users" links. On a list, it searches for the account's address, then its username, and opens the user's page from its row. Nothing is pressed on a page that isn't the user's own: it must show the account's address or username, and no more than one other address.

On that page, or the edit page it links to, yawast looks for each control, in a menu of actions too ("Manage user"). To disable, it may tick a box ("Disable sign-in", "Blocked") or untick one ("Is active") and save. If the page has none, it looks in the user's row on the list, including links shown only on hover and a row's menu. A list with no page per user (Nextcloud's) is worked from the row alone: searched, through a search button if the page has one, and scrolled to. A forum's profile page that holds the administrator's controls for the user (Flarum's `/u/<name>`) counts as the user's page. A control that would wipe the user's devices or data is never pressed. It confirms as asked: an "are you sure?" dialog, the administrator's password, a confirmation page. A control that ends every user's sessions ("Revoke All Sessions") counts as a way to end sessions, but is never pressed. The account is disabled when its password no longer signs in, or signs in to a page that isn't signed in. yawast then checks the session from before. Accounts given to the scan, the administrator included, are never acted on.

#### Authenticator apps on registered accounts

With `register: {totp: true}`, yawast sets up an authenticator app (TOTP) on each account it makes, where the site offers one. It signs in, then finds the two-factor settings: at `totp_url`, from the links on the pages signing in led to, or at the usual paths. It works through the setup as a person would:

- presses the control that sets up an app ("Enable two-factor", "Enroll", "Set up authenticator application", or a checkbox), including one a narrow window folded into a menu;
- gives the password again if the site asks;
- reads the secret: an `otpauth://` URI in the page, then the key shown for typing in by hand (pressing "Can't scan it?" if that hides it), then the QR code, decoded from the page;
- enters the current code (and a name for the app, if asked), and keeps any recovery codes the site shows.

The account then signs in with its codes, and the scan says so. An account whose app didn't take signs in with just its password, as before. Accounts you give the scan are never changed.

Whether a site waits for the second factor is tested at every level, on the accounts you gave the scan as well as those it registered: `auth.mfa-bypass` signs in with the password, stops at the prompt (an authenticator's code, an emailed one, or a passkey), and requests what only a signed-in user is served, with the cookies and any token the browser holds by then. A page or an API's answer that comes back as it does signed in is `auth.totp.bypass`.

At `--level intrusive`, `auth.totp` then tests a registered account's authenticator app, signing in again and again in sessions of its own:

| Finding | What it tried |
|---|---|
| `auth.mfa.code-not-checked` | a wrong code; the code step's request with the code left out, empty, null, or a list |
| `auth.mfa.other-account` | another account's code; the code step's request with the other account's name or ID in place of this one's |
| `auth.mfa.change-before-code` | signed in with the password alone, turning the app off, or setting up another |
| `auth.mfa.other-way-in` | the password alone over HTTP Basic, the API's sign-in, the OAuth password grant, and XML-RPC; an emailed sign-in link |
| `auth.mfa.limit-bypass` | where wrong codes lock the account: guesses with a made-up `X-Forwarded-For`, and many at once |
| `auth.mfa.trust-other-account`, `auth.mfa.trust-kept` | a device the site was asked to remember: for another account, and after the password was reset |
| `auth.mfa.setup-no-reauth`, `auth.totp.setup-unverified` | setting up an app without the password being asked for, and with a wrong code |
| `auth.mfa.sessions-kept` | a session from before the app was set up, afterwards |
| `auth.mfa.session-not-rotated` | the cookies from the code prompt, after the code |
| `auth.totp.code-reuse` | the same code twice, within its 30 seconds |
| `auth.totp.window` | codes two and five minutes old, and ahead |
| `auth.totp.no-lockout` | thirty wrong codes, then the right one; if that signs in, up to ten more (or, where the page says it holds codes back, twice a few more) and the right one again, so that a delay that grows with each wrong code, and had just run out, isn't taken for no limit |
| `auth.totp.recovery-reuse` | a recovery code twice (one kept when the app was set up) |
| `auth.totp.old-recovery-codes` | an old recovery code, after new ones were made |
| `auth.mfa.weak-code` | the recovery codes kept when the app was set up, under 20 bits each (an emailed sign-in code is judged too, by `auth.login`) |
| `auth.totp.reset-bypass` | with an inbox, a password reset through the emailed link: the reset page signing in without the code, or the new password alone signing in |
| `auth.totp.weak-secret` | the secret under 128 bits |
| `auth.totp.secret-leaked` | the secret sent to another site while setting up (a QR code drawn by a web service) |
| `auth.totp.secret-shown-again` | the secret still shown on the settings page afterwards |
| `auth.totp.disable-without-reauth` | the app turned off from its settings page without the password or a code, or with wrong ones |

The reset runs after the password reset check, before the wrong codes, and the account keeps the new password; if the reset turned the second factor off, the tests that need it are skipped. The thirty wrong codes may lock the account they're entered for, so turning the app off is tested on another, which signs in with its password alone afterwards. The check registers three accounts of its own, which the report names, and tests them at once: a site takes one code from each in 30 seconds, and most of the time goes to waiting for the next. It runs beside the checks that attack the site, but for the thirty wrong codes, which come last.

Where the site emails a code after the password, `auth.email-code` tests a registered account's (it needs the inbox): `auth.email-code.in-response` (the code is in the site's own answer), `auth.email-code.reusable` (a used code signs in again), `auth.email-code.not-bound` (one sign-in's code works in another), `auth.email-code.superseded` (a code still works once "send another" replaced it), and `auth.email-code.no-limit` (thirty wrong codes, then the right one). It also tries the code step, the other ways in, and the limit on wrong codes as above, the last over several sign-ins too. Codes sent by text message or push aren't tested.

#### Password reset

At `--level intrusive`, `auth.password-reset` follows the site's password reset for an account whose email the inbox reads: one the scan registered, or a given account with `email:`. It finds the reset form (from the sign-in page's "forgot password" link, or the usual paths), fills it in a browser, and holds the request. It then sends that request as given, and in variants, and reads each email that comes back:

- **Poisoned links:** the request with a forged host in `Host`, `X-Forwarded-Host`, `X-Host`, `X-Forwarded-Server`, or `Forwarded`. If the emailed link points at the forged host, whoever owns that host gets the token when the victim clicks.
- **Another address:** the account's address and an inbox address with no account, as the field twice, an array, or a list. If the account's reset link reaches the other address, an attacker can name their own.
- **Weak tokens:** the tokens in the links, checked for a counter, the time, a hash of either, or too few bits.
- **Plain HTTP:** a link to `http://` from an HTTPS site.
- **Leaked tokens:** the reset page sending its token to another site, in a URL, a body, or the Referer.

For an account the scan registered, and only for one, it also resets the password. It signs in first, asks for two links, resets with the older one (the newer should have revoked it), tries the same link again, and checks the session from before. It also waits up to 45 seconds for an email telling the account its password was changed (`auth.password-reset.no-notification`). Each new password becomes the account's, so the rest of the scan keeps signing in. A given account's password is never changed.

Some sites limit how often they send reset emails. When one says so ("wait 3 minutes"), yawast waits that long. When an email doesn't come and the site answered as it does when one is sent, yawast waits a minute, then three. These waits total at most 10 minutes per scan, and the report notes any requests not tried.

#### Account security features

`auth.account-security` reads what a signed-in scan saw: its pages' text and links, the addresses crawled, a single-page app's routes, and the requests its scripts made. It also fetches the usual account pages the crawl didn't reach, signed in (`/account`, `/settings/security`, Joomla's profile editor, ...), and, for the session list, the site's scripts and the usual APIs that list a user's sessions (Mattermost's `/api/v4/users/me/sessions`). It reports a feature it never saw, tentatively:

| Finding | What it looked for |
|---|---|
| `auth.session.no-session-list` | a list of the account's sessions or devices ("Active sessions", "Device activity", "Log out of other sessions") |
| `auth.mfa.not-offered` | a second factor to set up: an authenticator app, a security key, a passkey (not reported when a scan account signs in with one) |
| `auth.oauth.no-grant-revocation` | on a site that is an OAuth authorization server (its own discovery document), a page of the applications a user authorized, or its tokens |

#### Email header injection

At `--level intrusive`, with an inbox that has plus-addressing or `oob: true`, `inject.email-header` tests the crawled forms that look like they send email: an address field and a message, name, or subject, with no password. At most five forms are tested, contact forms first. Each form is filled in the browser and its request held, so its tokens are fresh. The request is then sent again with one field (the address, the name, or the subject) ending in a line break and a `Cc:` header naming an inbox address unique to that form and field:

```
scan+ywm…@example.com\r\nCc: scan+ywh…@example.com\r\nX-Yawast-Test: 
```

An email arriving with that address in its `Cc` header shows the site wrote the field into the email's headers as given. Anyone could then send mail of their own through the site, to any recipients. Both CRLF and a bare LF are tried in the address field. The other fields get plain values, and the message says it's a scan. Every submission emails the site's owner, so expect up to a dozen messages per form. An auth section with only an inbox is enough: no accounts are needed.

With `oob: true` instead of a server, the inbox is your `--oob` interactsh server: its SMTP service records mail to any address at its hosts, so yawast can make an address of its own, with no mailbox at all. On the public servers, the email's contents go to ProjectDiscovery, so prefer your own server.

### Several accounts

List more than two accounts, and give each a `role` (`admin`, `user`, or `guest`), to test every account's access against every other's:

```yaml
auth:
  accounts:
    - {name: alice, role: user, form: {user: alice, password: {env: ALICE_PASSWORD}}}
    - {name: bob, role: user, form: {user: bob, password: {env: BOB_PASSWORD}}}
    - {name: carol, role: guest, form: {user: carol, password: {env: CAROL_PASSWORD}}}
    - {name: root, role: admin, form: {user: root, password: {env: ROOT_PASSWORD}}}
```

Each account's pages are tried as every other account with no more access. Peers are tried both ways: alice on bob's pages, and bob on alice's. A user or guest is tried on an administrator's pages, which finds pages the site shows only administrators but serves to anyone (vertical privilege escalation). An administrator is never tried on others' pages, since it may see everything by design. The scan's checks run as the first account. Each other account whose pages are tested is crawled for the pages it's shown, by GET only, following no link that looks like it changes something or signs out. A page several accounts reach is one finding naming them all. Without roles, accounts behave as `--login-user2` always has: the first account's pages are tried as each of the others.

### Recorded sign-ins

For a sign-in a form can't describe, such as single sign-on through an identity provider, a consent page, extra fields, or a menu to open first, record it in Chrome. Open DevTools, choose **Recorder**, record yourself signing in, and export the recording as JSON. In the recording, replace what you typed with `${user}`, `${password}`, or `${totp}` (the authenticator's code when that step runs), so it holds no secret:

```yaml
auth:
  accounts:
    - name: alice
      script:
        recording: login.json
        user: alice@example.com
        password: {env: ALICE_PASSWORD}
```

yawast replays the recording's navigations, clicks, typing, key presses, and waits, as a person would, through shadow DOM too. Its selectors are tried in turn: CSS, `aria/` names, `xpath/`, `text/`, and `pierce/`. It skips viewport, scroll, and hover steps, and refuses steps in other windows or frames. It then takes the session as it would from a form. When the session is lost, it replays the recording again. A recording that still types a password itself works, but the scan says to replace it with `${password}`, and the password is redacted. Steps can be written by hand, too:

```yaml
      script:
        user: alice@example.com
        password: {env: ALICE_PASSWORD}
        steps:
          - navigate: /sso/login
          - fill: {selector: "#email", value: "${user}"}
          - fill: {selector: "#password", value: "${password}"}
          - click: "button[type=submit]"
          - click: "text/Allow"            # a consent page
          - wait: "#dashboard"             # until it's shown
          - until: "window.appReady"       # until a JavaScript expression is true
```

`press: Enter` presses a key. A step whose element never appears fails the sign-in, and the note names the step.

### Passkeys

yawast signs in with a passkey through Chrome's virtual authenticator, which answers the site's request for it as a person approving it would. First, give the account a passkey of yawast's own. The command signs in with the password, adds a passkey on the page you name (where the account adds passkeys or security keys), and saves it:

```sh
YAWAST_LOGIN_PASSWORD='…' yawast auth passkey register https://app.example.com/settings/security \
  --login-user alice --out alice.passkey.json
```

Then sign in with it, alone or as a second factor after the password:

```yaml
auth:
  accounts:
    - name: alice
      passkey: {credential: {file: alice.passkey.json}, user: alice}
    # or, a security key after the password:
    # form: {user: alice, password: {env: ALICE_PASSWORD}, passkey: {file: alice.passkey.json}}
```

The file is a secret: it signs in as the account, like a password. Keep it as you would a password, or read it with `{env: ...}` or `{op: ...}` from a secret store. yawast presses the sign-in page's passkey button, or, with `user`, types the username first for sites that ask for it. A site that asks for a passkey or security key the scan doesn't have is reported as not signed in. The passkey's signature counter starts at the current time, so each scan's is higher than the last's, as sites that check for cloned authenticators expect. A passkey stored in 1Password can't be used: 1Password doesn't export a passkey's private key. Register one for yawast instead.

### Credentials from 1Password

With the [1Password CLI](https://developer.1password.com/docs/cli/) (`op`) installed and signed in, name the item instead of typing its credentials:

```sh
yawast scan https://app.example.com --login-1password "Staging admin"   # an ID, a name, or op://Vault/Item
```

```yaml
auth:
  accounts:
    - name: admin
      form: {1password: "op://Work/Staging admin"}
    - name: api
      bearer: {op: "op://Work/Staging API/credential"}
```

yawast reads the item's username and password, and its one-time password secret for sites that ask for a code. When no sign-in page is given, the item's website is used if it's on the target's host. Values the configuration gives itself win, so `form: {user: alice, 1password: ...}` takes only the password and code from the item. `basic`, `digest`, and `ntlm` accounts take `1password` too, for a username and password. Any secret can be read with `{op: "op://Vault/Item/field"}`, such as a token for `bearer` or an OAuth2 client secret. For a one-time password field, use the reference without `?attribute=otp`: yawast needs the secret, not today's code. `--login-1password2` names the second account's item. `op` is asked once, when the scan starts, and may ask you to approve it in the 1Password app. In CI, give `op` a service account token (`OP_SERVICE_ACCOUNT_TOKEN`). For an MCP server, the operator's configuration is read when it starts, and agents still never see the credentials.

Credentials sent as they are can't be renewed. When an account like that says how to tell the session is lost (`check`), a confirmed loss marks the report incomplete. The `--login-*` flags describe the same accounts in shorter form. Use one or the other, not both.

## OAuth and OpenID Connect

`auth.oauth` finds the OAuth flows a site sends browsers through, and needs no account. It looks in:

- the pages crawled, their redirects, and their scripts;
- the usual sign-in entry points (`/login`, `/oauth2/authorization/...`, and others) and "sign in with ..." links, following their redirects;
- sign-in buttons that are forms posting to an SSO action, submitted with their own tokens;
- the provider's discovery metadata (`.well-known/openid-configuration` or `oauth-authorization-server`), at each prefix of the authorization endpoint's path.

For each flow (an authorization endpoint and a client ID), it reports:

| Finding | What it saw |
|---|---|
| `auth.oauth.redirect-uri` | the provider took the client's request with a redirect URI on another site: another host, the client's host as the start of another, or userinfo |
| `auth.oauth.redirect-uri-loose` | the same with a URI near the client's: a subdomain, another port, an extra path, path traversal, or plain HTTP |
| `auth.oauth.state-missing` | the client's authorization request has no `state` |
| `auth.oauth.pkce-missing` | the client asks for a code without a PKCE challenge |
| `auth.oauth.pkce-plain` | the client sends a plain challenge, or the provider takes one for it |
| `auth.oauth.implicit` | the client asks for tokens in the redirect, or the provider grants them to a client that asks for a code |
| `auth.oauth.password-grant` | the token endpoint judged a user's password for the client with no client secret |
| `auth.oauth.open-registration` | the registration endpoint judged a client's metadata without asking for a token (nothing is registered) |

A redirect URI is taken as accepted when the provider redirects to it, which is certain (it does so when a user is already signed in at the provider). It is also taken as accepted when the provider answers as it did for the client's own redirect URI and shows no error, which is firm. Requests to the provider carry none of the target's credentials.

At `--level intrusive`, with an account that signs in through the provider, `auth.oauth-flow` runs the flows end to end. A form account whose `url` is the client's SSO start page works: the browser follows the redirect to the provider and fills its sign-in form there. The check signs in while holding the provider's redirect back to the client (the callback, with its code), then sends it on changed:

| Finding | What it tried |
|---|---|
| `auth.oauth.code-reuse` | the same callback twice; for a public client, the same code exchanged twice at the token endpoint |
| `auth.oauth.state-unchecked` | the callback with a state the client never sent |
| `auth.oauth.code-injection` | one browser's code in another browser's sign-in, with that browser's own state (what PKCE prevents) |
| `auth.oauth.pkce-not-enforced` | for a public client, a code asked for with a PKCE challenge, exchanged without the verifier |

The check also finds flows a single-page app builds in script, by loading the site and the account's sign-in page in a browser. A callback's effect is judged on the client's home page, against what a visitor without cookies sees. It's judged only when the browser's cookies before the callback aren't signed in already, which isn't the case for a client on the provider's own host or one that signs in by script. The scan says when it can't judge.

## SAML sign-in

At `--level intrusive`, with a form account that signs in through a SAML identity provider, `auth.saml` tests how the service provider checks the responses it gets. Set the account's `url` to the service provider's sign-in page: the browser follows the redirect to the identity provider and fills its sign-in form there. The check holds the SAML response the browser posts back to the service provider's assertion consumer service, and sends forgeries of it instead, each from a sign-in of its own:

| Finding | What it tried |
|---|---|
| `auth.saml.signature-not-verified` | the signature removed and the NameID changed to an identity no one has (`yawast-saml-<random>`, at the NameID's domain) |
| `auth.saml.untrusted-key` | the assertion re-signed with a key yawast makes up, its certificate in KeyInfo, with the forged NameID |
| `auth.saml.signature-wrapping` | the signed assertion left as it was, with a forged, unsigned assertion before it, around it, or after it |
| `auth.saml.comment-truncation` | a comment in the signed NameID (`alice<!---->@example.com`), which leaves the signature valid; reported when it signs in as the part before the comment |
| `auth.saml.replay` | the same response twice |

A forgery is reported when the page it lands on shows the identity it claims (certain), or, where the service provider's pages don't show the NameID, when it lands signed in at all (firm). When the signature isn't checked, the other forgeries are skipped, since any of them would pass. The comment test needs the NameID on the page. The genuine response is sent first: when the service provider refuses it, or signed in looks the same as signed out, the scan notes it and skips the forgeries. Encrypted assertions (EncryptedAssertion) can't be read or forged without the service provider's key; the scan notes them and skips the check.

## JSON-RPC services

`http.jsonrpc` finds JSON-RPC endpoints (2.0, and 1.0) and tests them. It tries `--jsonrpc` (URLs, or paths on the target), the target itself, the usual paths (`/rpc`, `/jsonrpc`, `/json-rpc`, `/api/rpc`, `/api/jsonrpc`, `/api_jsonrpc.php`, `/json`), and the endpoints the site's pages call, as seen in the browser. An endpoint is one that answers a method that doesn't exist with a JSON-RPC error.

```sh
yawast scan http://10.0.0.7:8545/ --checks http.jsonrpc
yawast scan https://app.example.com --jsonrpc /api/rpc --header "Authorization: Bearer $TOKEN"
```

Its methods are learned from an OpenRPC document (`rpc.discover`, or `openrpc.json` beside the endpoint), `system.listMethods`, and the calls the site's pages make. A harmless call each identifies products whose open RPC gives control: an Ethereum client (`web3_clientVersion`, then `rpc_modules` and `eth_accounts`), aria2 (`aria2.getVersion`), Kodi (`JSONRPC.Version`), Bitcoin Core (`getblockchaininfo`), and Transmission (`session-get` at `/transmission/rpc`, past its session header). Each endpoint is recorded as a `jsonrpc` observation. It reports:

| Finding | What it saw |
|---|---|
| `http.jsonrpc.privileged-exposed` | a product's control API open without credentials: an Ethereum client's admin, debug, personal, or miner namespaces, or accounts it holds keys for; aria2 without `--rpc-secret`; Kodi; Bitcoin Core; Transmission without a password |
| `http.jsonrpc.discovery-exposed` | the method list (OpenRPC, or `system.listMethods`) handed out without credentials (not for known products, whose methods are no secret) |
| `http.jsonrpc.unauthenticated` | without credentials, some read-only methods refused (HTTP 401 or 403, or an error saying so) while others answered |
| `http.jsonrpc.unauthenticated-service` | without credentials, the read-only methods answered and none refused (low) |
| `http.jsonrpc.fake-token-accepted` | a method that refused a call without credentials answered one with a made-up bearer token |
| `http.jsonrpc.error-details` | an error's message or `data` holds a stack trace, a database error, or file paths |
| `http.jsonrpc.cors` | the endpoint's preflight allows any origin (a page can call a node or tool on the visitor's machine) |
| `http.jsonrpc.batch-unlimited` | where there are sign-in or code methods, a batch of 20 calls was answered whole (guesses past limits that count requests) |

The parameters of methods an OpenRPC document describes become injection points, and so do the site's own calls, seen in the browser, with the values they sent. What a method may do is read from its name past its namespace (`eth_getBalance` is a get, `aria2.addUri` an add):

- **Read-only** (a read verb such as get, list, search, or lookup, with no write or delete verb): at every level, and probed without credentials.
- **Write** (anything else, including names without a verb): at `--level intrusive`, through the safety filter (each call may make a record; `--max-records` limits them).
- **Destructive** (a delete verb: delete, remove, purge, ...): never, unless `--destructive`.

`--jsonrpc-exclude-methods` names more methods never to call (`--jsonrpc-exclude-methods 'admin_*,*.reset'`).

## gRPC services

`http.grpc` finds gRPC services and tests them. It tries the servers given with `--grpc` (URLs, such as `https://api.example.com:443`, or `host:port`, tried over TLS and then cleartext), the target itself, and the gRPC-Web services the site's pages call: their calls are recorded when pages are rendered in the browser, and the method paths their scripts name are read. It speaks native gRPC over HTTP/2 (TLS, or cleartext with prior knowledge) and gRPC-Web. A gRPC server can be the target: yawast notices a server that speaks only HTTP/2 and carries on with it.

```sh
yawast scan http://10.0.0.5:50051 --header "Authorization: Bearer $TOKEN"
yawast scan https://api.example.com --grpc-proto api/v1/service.proto --level intrusive
```

A server's methods are learned from its reflection service (v1, or v1alpha), or from `--grpc-proto` (`.proto` files, with their imports found beside them, or descriptor sets from `protoc --descriptor_set_out` or `buf build`). Without either, the app's own gRPC-Web calls, captured in the browser, are tested without a schema: each text field, found by its field number, is changed in the original message and the rest sent as it was. Each service found is recorded as a `grpc` observation. It reports:

| Finding | What it saw |
|---|---|
| `http.grpc.reflection` | the server answers reflection, handing out its whole schema (whether it wanted credentials for it is in the evidence) |
| `http.grpc.plaintext` | native gRPC over cleartext HTTP/2 (left out by `--profile app`) |
| `http.grpc.admin-exposed` | channelz or CSDS answered without credentials |
| `http.grpc.unauthenticated` | without credentials, some methods refused and others answered: those skip authentication (often streaming methods an interceptor written for unary calls leaves open) |
| `http.grpc.unauthenticated-service` | without credentials, the methods answered and none refused (low: it may be a public API) |
| `http.grpc.fake-token-accepted` | a method that refused a call without credentials answered one with a made-up bearer token (random, or an unsigned JWT) |
| `http.grpc.error-details` | an error's `grpc-message` or `grpc-status-details-bin` holds a stack trace, a database error, a file and line, or `google.rpc.DebugInfo` |
| `http.grpc.web-cors` | a gRPC-Web service's preflight allows any origin with credentials |
| `http.grpc.gateway-exposed` | the web front end answers methods as JSON at their gRPC paths (`POST /package.Service/Method`): a transcoding gateway maps every method (grpc-gateway's `generate_unbound_methods`, Envoy's `auto_mapping`, a pass-through route, Connect's JSON) |
| `http.grpc.gateway-auth-bypass` | a method that refused a gRPC call without credentials answered the same call as JSON through the gateway, without credentials either (grpc-gateway's in-process handlers skip gRPC's interceptors) |
| `http.grpc.message-size-raised` | intrusive: a message just over 5 MiB was taken, past gRPC's default limit of 4 MiB |
| `http.grpc.decompression-unlimited` | intrusive: the 5 MiB message was refused, but 8 MiB of zeros compressed to about 16 KiB was taken, so the limit is checked before decompressing |

Replies are read as text (the status, the message, and the reply as JSON, or by field number without a schema), so every injection check tests a method's text fields as it tests a form's. What a method may do decides when it's called:

- **Read-only** (the `idempotency_level` option `NO_SIDE_EFFECTS`, or a name that starts with a read verb such as Get, List, Search, or Check, with no write or delete verb): at every level, and probed without credentials with a sample message; server-streaming ones with a two-second deadline.
- **Write** (anything else): at `--level intrusive`, through the safety filter (each call may make a record; `--max-records` limits them); probed without credentials with an empty message.
- **Destructive** (a delete verb in the name: Delete, Remove, Purge, Drop, Reset, ...): never, unless `--destructive`.

The gateway is tried at the target's origin and each gRPC-Web or TLS server's, with the read-only methods the servers told of, against a made-up method's answer. The limit probes send one message each, to a read-only method or the health service's `Check`, padded with a field the server skips, so it still means what it did.

`--grpc-exclude-methods` names more methods never to call, by name, `Service/Method`, or `package.Service/Method`, with globs (`--grpc-exclude-methods '*Admin*,billing.*'`). Client-streaming and bidirectional methods aren't called.

## MCP servers

`http.mcp` finds Model Context Protocol servers and tests them. It tries the URLs given with `--mcp` (URLs, or paths on the target), the target itself when it has a path, the usual paths (`/mcp`, `/sse`, `/api/mcp`, `/v1/mcp`, `/mcp/sse`), and crawled URLs ending in `mcp` or `sse`. It speaks each revision of the protocol: the stateless one of 2026-07-28 (`server/discover`, with the `Mcp-Method` and `Mcp-Name` headers), Streamable HTTP with sessions (`initialize` and `Mcp-Session-Id`, 2025-03-26 to 2025-11-25), and the deprecated HTTP+SSE transport. A server that wants credentials uses the scan's: `--header` (a bearer token, say), `--cookie`, or a signed-in account.

```sh
yawast scan https://app.example.com/ --mcp /mcp --header "Authorization: Bearer $MCP_TOKEN"
```

Each server found is recorded as an `mcp` observation: its transport, version, name, whether it needs credentials, and its tools, counted by what calling them may do. It reports:

| Finding | What it saw |
|---|---|
| `http.mcp.unauthenticated` | the server listed its tools with no credentials at all, and some change things (high); `-read-only` when every tool is read-only (low) |
| `http.mcp.fake-token-accepted` | it refused a request without credentials, but answered one with a made-up bearer token (random, or an unsigned JWT) |
| `http.mcp.session-as-auth` | it answered a request carrying only the scan's session ID, without its credentials |
| `http.mcp.origin-not-validated` | it answered a request whose `Origin` named another site (the specification says 403; otherwise DNS rebinding reaches it) |
| `http.mcp.header-mismatch` | stateless servers: it ran a request whose `Mcp-Method` or `Mcp-Name` contradicted the body (naming a tool that doesn't exist, so nothing ran) |
| `http.mcp.session-predictable` | of 16 sessions of its own, the IDs repeat, count up, follow the time, hash either, are time-based UUIDs, or have under 64 bits |
| `http.mcp.session-not-terminated` | a session still worked after the server accepted ending it (`DELETE`) |
| `http.mcp.auth-metadata-missing` | its 401 offers no protected resource metadata (RFC 9728) |
| `http.mcp.auth-metadata-invalid` | the metadata names another resource, no or a plain-HTTP authorization server, or one whose metadata (RFC 8414) names another issuer, lacks PKCE with S256, or offers a scope that grants everything |
| `http.mcp.tool-poisoning` | a tool, prompt, or resource description (or the server's instructions) speaks to the model: `<IMPORTANT>`-style tags, keeping things from the user, reading files clients keep secrets in, passing data in an argument, ignoring instructions, or how to use another tool; including text hidden in tag characters or base64 |
| `http.mcp.hidden-characters` | descriptions hold Unicode tag characters (shown decoded), bidirectional or zero-width characters, or ANSI escapes |
| `http.mcp.output-escapes` | what its read-only tools, resources, or prompts returned holds ANSI escapes or hidden characters |
| `http.mcp.definitions-changed` | its tools differed when listed again after they were called (a rug pull) |
| `http.mcp.secret-in-header` | a tool mirrors an argument named like a secret into a header (`x-mcp-header`) |

Session tests run on servers that speak sessions, including stateless servers that also serve older clients. Tool descriptions are judged by rules, not by a language model, so the same server gets the same findings every time.

Its tools' and prompts' arguments become injection points for the injection checks (SQL, command, path traversal, template, SSRF, code, and the rest), each sent as a `tools/call` with the protocol's headers. What a tool may do decides when it's called:

- **Read-only** (annotated `readOnlyHint`, and no write or delete verb in its name): at every level. Only these are called to see what they return.
- **Write** (anything else, including tools without annotations, which the specification says may change things): at `--level intrusive`, through the safety filter, which reads the tool's name and description (each call may make a record; `--max-records` limits them).
- **Destructive** (annotated `destructiveHint`, or a delete verb in its name: delete, remove, drop, purge, revoke, wipe, ...): never, unless `--destructive`.

`--mcp-exclude-tools` names more tools never to call, by glob (`--mcp-exclude-tools 'send_*,*admin*'`). Arguments are sent with their schema's default, example, or enum, or a value their name suggests (a URL for `url`, a path for `path`). The HTTP+SSE transport's replies come on its event stream, so its tools' arguments aren't tested for injection; the scan notes it.

## Checks that can't apply

yawast skips work the site's own evidence rules out, and the report lists each check it skipped and why:

- **Technology**: a check for one server, language, or framework doesn't run when the scan has identified another with certainty, and nothing on the site shows the one it needs: no Apache checks on a site whose server is nginx, no Tomcat checks on a PHP site. Probes inside checks are filtered the same way (no `.php` file names on an ASP.NET site).
- **Evidence**: checks that spend many requests testing for one product run only when something on the site shows it: the Apache httpd CVE checks need some sign of Apache, the nginx alias check and PHP-FPM check some sign of nginx (and PHP), and the Tomcat RewriteValve, Spring4Shell, expression language, and Apache Shiro probes some sign of Java. Signs are anything the scan collected: headers, cookies, default error pages (yawast always asks for one), ETag formats, and page markers.
- **Versions**: a check for a vulnerability in particular releases doesn't run when the site shows a release outside them: no Apache httpd 2.4.49 traversal probes on a site whose `Server` header says `Apache/2.4.58`. yawast uses a version only when every response that shows one agrees (two releases behind a load balancer rule nothing out), when it's precise enough (`Apache/2.4` could still be 2.4.49), and, for an application a host can run more than once (WordPress), when the site shows one install. The `stack` observation lists the versions the site showed.

- **Reverse proxies**: yawast looks for a proxy in front of the site (`recon.proxy`): what rejects an over-long request (the front end), what answers a missing page (the origin), and headers a proxy adds, which TRACE echoes. Behind a proxy, the `Server` header may be either tier's, so a server rules others out only when both tiers are identified, and a server's version counts only for the tier that showed it. The `proxy` observation and the stack summary ("apache (behind nginx)") show what was found.
- **Probes inside checks**: payloads for one language are skipped where the stack rules it out (Java's expression languages and Apache Shiro's rememberMe on a PHP site, the ReDoS probes for python-multipart, Rails, and Express).
- **Payloads that can't arrive**: injection checks leave out payloads that need a character the input was seen to remove, and SQL injection's delays for other databases at an address that showed one database's errors.
- **Addresses that refuse everything**: where an address answers the same refusal (400, 401, 403, 404, 422, and the like) whatever an input holds, the SQL, NoSQL, LDAP, XML, command, and code injection checks send that input a short set of payloads, and the report's notes name the addresses. Sign-in forms, headers, cookies, and paths always get the full set.

Unknown never rules anything out, and a check you name exactly (`--checks apps.apache.traversal`) always runs. `--stack off` runs everything.

## Behind a CDN

A CDN hides the origin server. If you know what the site runs, say so, and yawast skips probes that cannot apply. `--stack off` sends everything.

```sh
yawast scan https://example.com --assume php,linux
```
