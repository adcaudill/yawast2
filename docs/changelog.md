---
layout: doc
title: Changelog
permalink: /changelog/
description: What changed in each version of yawast.
---

<!-- Generated from CHANGELOG.md by scripts/update-site-data.sh; edit that instead. -->

## 0.17.0 - In Development

**New checks**

* JSON-RPC services (`http.jsonrpc`): endpoints at the target, common paths, `--jsonrpc`, or called by the site's pages. It reports products whose open RPC gives control (Ethereum clients' admin and debug namespaces and unlocked accounts, aria2 without a secret, Kodi, Bitcoin Core, Transmission without a password), published method lists, methods that answer without credentials or with a made-up token, error details, CORS, and batching beside sign-in methods. Methods from OpenRPC documents and the site's own calls are tested by the injection checks, classified by their name: read-only at every level, others at `--level intrusive`, destructive never; `--jsonrpc-exclude-methods` holds back more. The site's JSON-RPC calls captured in the browser were tested at intrusive whatever they did; they now follow the same rules.
* gRPC services (`http.grpc`): native gRPC (TLS or cleartext) and gRPC-Web, as the target, with `--grpc`, or called by the site's pages. It reports server reflection, cleartext transport, exposed admin services (channelz, CSDS), methods that answer without credentials (including streaming methods an interceptor skips) or with a made-up token, error details, gRPC-Web CORS, methods a transcoding gateway exposes as JSON (and answers around the server's authentication), and, at `--level intrusive`, raised message-size limits and decompression past the limit. Methods' fields are tested by the injection checks, with the schema from reflection or `--grpc-proto` (`.proto` files or descriptor sets), or without one from the app's own gRPC-Web calls captured in the browser. Read-only methods are tested at every level, others at `--level intrusive`, destructive ones never; `--grpc-exclude-methods` holds back more.
* SAML sign-in (`auth.saml`, `--level intrusive`, with an account that signs in through the identity provider): holds the SAML response the browser posts to the service provider and sends forgeries of it, reporting a service provider that doesn't verify the signature, verifies it with the key the response carries, reads its user from an assertion other than the signed one (signature wrapping), stops reading the NameID at a comment, or takes the same response twice.
* MCP servers (`http.mcp`): finds Model Context Protocol servers, in every revision of the protocol (stateless Streamable HTTP, sessions, and HTTP+SSE), and reports use without credentials or with a made-up token, sessions taken for authentication, missing Origin checks, routing headers that contradict the body, predictable or undying sessions, broken OAuth metadata, instructions and hidden text in tool descriptions, escape sequences in what tools return, and tools that change mid-scan. Its tools' and prompts' arguments are tested by the injection checks: read-only tools at every level, others at `--level intrusive`, destructive ones never. `--mcp` names servers to test, and `--mcp-exclude-tools` tools never to call.

**Known vulnerabilities**

* Apache Airflow before 1.10.11 (`apps.airflow`): the experimental REST API open without credentials (CVE-2020-13927), and the example DAG that runs a triggered run's message as a shell command (CVE-2020-11978), shown by reading both; at `--level dangerous`, proved by a run that prints a marker the shell computes. Airflow's version is now read from its pages, for outdated-software findings.
* Apache Druid before 0.20.1 (`apps.druid`): the indexer's sampler running JavaScript the request turns on (CVE-2021-25646), proved by a function returning a product the server computes; the sampler stores nothing. Druid's version is read from `/status`.
* Apache HugeGraph Server (`apps.hugegraph`): the Gremlin sandbox bypass (CVE-2024-27348), shown by a system property the sandbox refuses, then allows once the script renames its thread; nothing is written and no process starts. Every release without authentication is affected, so the version doesn't rule it out.
* Apache OFBiz (`apps.ofbiz`): the authentication bypass (CVE-2023-51467), shown on `ping`; and XML-RPC deserializing objects, without credentials (CVE-2020-9496) or through the bypass (CVE-2023-49070), firm from a harmless object and certain with `--oob` (a URLDNS object, which only makes the server look up a host). OFBiz's version is read from its pages.
* Apache Spark (`apps.spark`): the web UI's `doAs` command injection with ACLs on (CVE-2022-33891). A refused random user shows ACLs are on; an affected version is then firm, a DNS lookup with `--oob` or timed sleeps at `--level intrusive` certain. Spark's version is read from its UI.
* Flask session keys (`http.flask-session`): session cookies signed with a known key, verified offline from the signature, nothing forged sent. On Apache Superset, its defaults and documented keys (CVE-2023-27524) on any version; elsewhere, Flask's tutorial keys and placeholders. Superset's version is read from its pages.
* Known framework secrets: cookies signed or encrypted with a secret from documentation or products' example configuration, verified offline (`http.known-secrets`: Express, Laravel `APP_KEY`, Rails `secret_key_base` in every cookie format Rails has used); ASP.NET ViewState MACs made with a published `machineKey`, in legacy and 4.5 modes (`http.viewstate.known-key`); and Symfony fragments signed with a known `APP_SECRET` (`http.symfony-fragment`), shown with a controller that doesn't exist. yawast's key lists are its own, each key traced to its source.
* More known vulnerabilities, each proved harmlessly and validated in a lab: Apache Struts 2 OGNL injection (S2-045, S2-057: OGNL computing a product into the response), Tomcat Ghostcat (CVE-2020-1938: WEB-INF/web.xml over AJP), PHP-CGI (CVE-2012-1823: `?-s` shows the source), Spring Cloud Function (CVE-2022-22963: a DNS lookup from Java with `--oob`, timed sleeps at `--level intrusive`), Next.js's middleware bypass (CVE-2025-29927), and Apache ActiveMQ (CVE-2023-46604: the version from OpenWire, and with `--oob` the broker fetching a URL, nothing created).
* Still more, harmlessly proved and lab-validated: ThinkPHP 5 (the invokefunction route, CVE-2018-20062, and the `_method` override: PHP computing `md5` of a marker), Drupalgeddon2 (CVE-2018-7600: a `#post_render` `sprintf`), Apache Shiro's `..;` authentication bypass (CVE-2020-1957), GeoServer's property name evaluation (CVE-2024-36401: a `Locale` it can't cast), Nacos without authentication and its `Nacos-Server` bypass (CVE-2021-29441), and Grafana's plugin path traversal (CVE-2021-43798). Grafana's version is read from its pages.
* And more: Jenkins's CLI file read (CVE-2024-23897: who-am-i naming a harmless file's line), Elasticsearch scripting (CVE-2014-3120's MVEL and CVE-2015-1427's Groovy sandbox escape, shown in a search's script field), Apache APISIX's default Admin API key (CVE-2020-13945), Metabase's setup token after setup (CVE-2023-38646: a connection test to port 1, nothing connects), and Spring Cloud Gateway's actuator SpEL injection (CVE-2022-22947: at `--level dangerous`, a route computing a product, removed after).
* Batch five: the PHP 8.1.0-dev backdoor (`User-Agentt: zerodium…` echoing a marker and a product), Jetty's WEB-INF disclosures (CVE-2021-28164 and CVE-2021-34429: web.xml through encoded dot segments; Jetty's version is now read from its `Server` header and checked for updates), Node.js 8.5.0's path traversal through `express.static` (CVE-2017-14849), files outside the root through `..%2f` (uWSGI's PHP plugin, CVE-2018-7490), and JBoss's HTTP invoker deserialization (CVE-2017-12149, CVE-2015-7501: firm from a harmless object, certain with `--oob`).
* Batch six: Rails Sprockets' live asset server reading any file (CVE-2018-3760), Apache Flink's log handler (CVE-2020-17519), the H2 web console (CVE-2022-23221 and CVE-2018-10054: an in-memory database's INIT computing a product into an error, nothing written; CVE-2021-42392's JNDI with `--oob`), nginx's range filter overflow on cached pages (CVE-2017-7529: only the cache key kept), and Spring Security's regex matchers (CVE-2022-22978: `http.forbidden-bypass` now tries a trailing `%0a` and `%0d`).
* Batch seven: Struts 2's S2-016 (CVE-2013-2251: a `redirect:` prefix) and S2-061 (CVE-2020-17530: tag attributes evaluated again), each a computed product; Supervisor's XML-RPC method walk (CVE-2017-11610: `os.path.basename` returning a marker); GlassFish's admin listener file read (CVE-2017-1000028: overlong UTF-8 dots, on the scanned origin and port 4848); and APISIX Dashboard's unauthenticated configuration export (CVE-2021-45232: only section names kept).
* Batch eight: Oracle WebLogic's console authentication bypass (CVE-2020-14882: its home page read signed in) and wls-wsat's XMLDecoder (CVE-2017-10271: firm, certain with `--oob` from a DNS lookup); Joomla's web services API listing its configuration for `public=true` (CVE-2023-23752: only setting names kept); Apache Airflow's default session key (CVE-2020-17526, in `http.flask-session`); and Shiro's `/./` bypass before 1.1.0 (CVE-2010-3863, in `apps.shiro-bypass`).
* Batch nine: Langflow's code validation running decorators (CVE-2025-3248: an exception holding a computed product), Openfire's admin console reached from `/setup/` (CVE-2023-32315: its log viewer, the log not kept), Struts 2's S2-032 (CVE-2016-3081: a `method:` parameter adding a computed header), and Django's `CommonMiddleware` open redirect (CVE-2018-14574: `inject.redirect` now asks for `//<host>` as the path).
* Batch ten: Vite's `/@fs/` bypasses (CVE-2025-30208 with `?raw??`, CVE-2025-32395 with a `#`), aiohttp's `follow_symlinks` static routes (CVE-2024-23334; aiohttp's version is now read and checked for updates), Nexus Repository's path traversal (CVE-2024-4956; Nexus's version is read), TeamCity's REST API through a missing page's `jsp` parameter (CVE-2024-27198), OFBiz's ProgramExport through webtools' main page (CVE-2024-38856: Groovy throwing a computed product), ActiveMQ 6's Jolokia without credentials (CVE-2024-32114), Metabase's GeoJSON file read (CVE-2021-41277), Nacos's Derby console (CVE-2021-29442: a read-only SELECT), and Digest authentication passed by a bare user name (Appweb, CVE-2018-8715).
* Batch eleven: Drupalgeddon (CVE-2014-3704) and Joomla 3.7.0's `com_fields` (CVE-2017-8917), each a product in MySQL's error; the Webmin backdoor (CVE-2019-15107: an echoed product); InfluxDB's empty-secret JWT (CVE-2019-20933); Gradio's file reads (CVE-2024-1561, CVE-2023-51449); ownCloud's graphapi `phpinfo()` (CVE-2023-49103: only variable names kept); Elasticsearch's site plugin traversal (CVE-2015-3337); Jetty's ConcatServlet (CVE-2021-28169); and Spring Framework on Jetty (CVE-2025-41242: truncated UTF-8, sent as written).
* Batch twelve: nginx-ui's open backups (CVE-2026-27944: only the zip's presence kept); n8n's form file read through a JSON body (CVE-2026-21858); Budibase's webhook-path authorization bypass (CVE-2026-31816); DataEase's token filter bypasses (CVE-2024-56511, CVE-2025-49001); ComfyUI-Manager's readable configuration (CVE-2025-67303); HugeGraph's default JWT secret (CVE-2024-43441); JimuReport's FreeMarker injection (CVE-2023-4450: a String built with `ObjectConstructor`); MinIO's cluster environment (CVE-2023-28432: only variable names kept); and OFBiz's StatsSinceStart fetch (CVE-2024-45507, with `--oob`).
* Batch thirteen: XWiki's search pages running Groovy (CVE-2025-24893, CVE-2024-31982: a printed product); Solr's PKI authentication bypass (CVE-2024-45216); ownCloud's pre-signed URLs with an empty key (CVE-2023-49105); TeamCity's `/res/../` traversal (CVE-2024-27199); calibre's content server file read (CVE-2024-6781); GeoServer's OGC filter SQL injection (CVE-2023-25157); the Kubio WordPress plugin's file inclusion (CVE-2025-2294); Druid's Kafka JndiLoginModule lookup (CVE-2023-25194, with `--oob`); and OFBiz 18.12.12 and 18.12.13 in the ProgramExport lab, where CVE-2024-38856's finding stands for CVE-2024-32113 and CVE-2024-36104.
* Generic checks against real CVEs: `inject.sqli` finds Django's CVE-2022-34265, Zabbix's CVE-2016-10134 and Cacti's CVE-2023-39361; `inject.el` finds Struts' S2-001 and S2-053 in forms; `inject.deserialization` finds fastjson's autoType and its 1.2.47 bypass; `inject.path-traversal` finds phpMyAdmin's CVE-2018-12613. To get there: SQL errors whose balanced input errs too are confirmed by a text the database computes into its error; the response comparer strips payloads echoed PHP-escaped, with quotes dropped or backslashed, and ignores Unix times and hex tokens; path traversal keeps an allowed value and adds `?/../` (an allow list cut at `?`). And `apps.mongo-express` for CVE-2019-10758, which 0.54.0's safe evaluation keeps from `inject.code`.
* Generic checks against real CVEs, a second group: `inject.sqli` confirms Joomla's CVE-2017-8917 (its extraction now also replaces the value and follows a comma, with MySQL's marker as hex); `inject.cmdi` finds Webmin's CVE-2019-15107 and Ruby Net::FTP's CVE-2017-17405 (a new form, `|command` in place of a file name); `inject.ssti` finds Spring Security OAuth's CVE-2016-4977; `inject.ssrf` finds WebLogic's CVE-2014-4210 (its SOAP client's connection error). A finding reported again more confidently (an in-band SSRF, then its lookup) keeps the more confident report. And `apps.grafana-redirect` for CVE-2025-4123.
* `http.static-traversal`, a generic check: /etc/passwd (and win.ini) through the root, Apache's stock aliases, the site's static directories and the usual ones, climbing out with `../` as written, encoded, double-encoded, after encoded slashes, and through a detour. It finds Apache httpd's CVE-2021-41773 and CVE-2021-42013, aiohttp's CVE-2024-23334, uWSGI's CVE-2018-7490, Node.js's CVE-2017-14849, and Nexus's CVE-2024-4956, each already a dedicated probe's, and the same flaw in servers with no CVE.
* Generic checks against real CVEs, a fourth group: `inject.ssti` and its expression language test find Struts 2's S2-007, S2-012, S2-013, S2-048 and S2-059, and `inject.deserialization` S2-052, after the expression test gained `' + (a*b) + '` (a quoted string) and reading a redirect's Location, and forms are filled as a person would fill them (an empty `age` with a number) before one field is tested; `inject.redirect` finds Jupyter Notebook's CVE-2020-26215 (`//<host>/` redirected to `//<host>`).
* Generic checks against real CVEs, a fifth group: `inject.path-traversal` finds Metabase's CVE-2021-41277 and Kubio's CVE-2025-2294; `inject.cmdi` Spark's CVE-2022-33891; `http.static-traversal` GlassFish's CVE-2017-1000028 (overlong UTF-8 dots, a deeper climb, and the directories holding the site's files first) and Jetty's CVE-2021-28164 and CVE-2021-34429 (WEB-INF through disguised dot segments, on Java); `inject.deserialization`, with `--oob`, WebLogic's CVE-2017-10271 (an XMLDecoder document replaced with a lookup) and OFBiz's CVE-2020-9496 (an XML-RPC `<serializable>` URLDNS object). `test/labs/generic-checks/validate.py` re-checks generic findings in labs built for dedicated probes.
* Discovery reaches more without help: `discovery.product-endpoints` makes the known parameterized endpoints of recognized products (a catalog, `internal/endpoints`) injection points, and `recon.root` records the pages its same-origin redirects lead to. From each site's root, with no start URL or request given, the generic checks now find Zabbix's CVE-2016-10134, Cacti's CVE-2023-39361, phpMyAdmin's CVE-2018-12613, Joomla's CVE-2017-8917, Webmin's CVE-2019-15107, Metabase's CVE-2021-41277, Spark's CVE-2022-33891, Kubio's CVE-2025-2294, WebLogic's CVE-2014-4210 and CVE-2017-10271, and OFBiz's CVE-2020-9496 (`test/labs/generic-checks/from_root.py`). An input seen twice keeps the sample with a value over an empty one, and a request sent on a keep-alive connection the server closed while it sat idle is sent again.
* Generic checks against real CVEs, a sixth group: `http.forbidden-bypass` finds TeamCity's CVE-2024-27199 and Apache Shiro's CVE-2020-1957 and CVE-2010-3863, after it counted a redirect to sign in as a refusal (as Java applications refuse) and gained three ways: after an open directory and `../` (the site's static directories, then common ones), a leading `/.`, and a segment and `..;`. `http.static-traversal` finds Spring on Jetty's CVE-2025-41242 (a new climb, on Java: UTF-8 characters whose low bytes spell `.%u002e`) and, from directories the product catalog now names for recognized products, Grafana's CVE-2021-43798, Flink's CVE-2020-17519 and Elasticsearch's CVE-2015-3337. The catalog adds two WordPress plugins, its probes asked for only where WordPress shows: `inject.path-traversal` finds Duplicator's CVE-2020-11738 and `inject.sqli` WP Google Maps' CVE-2019-10692 from the site's root. A new lab validates `apps.rails` on Rails' CVE-2019-5418. Not found by the generic checks (their dedicated checks find them): DataEase's CVE-2024-56511 (refused with a 500, through a directory nothing links), Openfire's CVE-2023-32315 (`%u002e%u002e` out of `/setup/`) and GeoServer's CVE-2023-25157 (inside a CQL string literal, on a layer named in its capabilities).
* Generic checks against real CVEs, a seventh group: `inject.redirect` finds Tomcat's CVE-2018-11784, serve-static's CVE-2015-1164, aiohttp's CVE-2021-21330 and fastify-static's CVE-2021-22963 (it asks for `//<host>/%2e%2e`, and the same before a few directories of the site's pages, where a directory redirect keeps the path as asked for); `inject.xxe` Solr's CVE-2017-12629 (a parameter whose value is an XML document gets the entity, as an XML body does; it also finds the JDK's XSLT processor resolving entities in a stylesheet sent as a form field, in `test/labs/xml`); `inject.sqli` SkyWalking's CVE-2020-13921 and its 8.3.0 `metricName` injection (no CVE), through GraphQL input objects' fields, which `http.graphql` now makes points (required fields filled in, an enum's first value, each target in a request of its own), and from a word where the page's own value is a syntax error already (a table name); `inject.ssrf` GeoServer's CVE-2021-40822 and Druid's CVE-2021-36749 (Druid 0.22.0 still fetches http URLs, and is reported for it); `inject.path-traversal` ColdFusion's CVE-2010-2861 (a `locale` is taken for a file name); `http.static-traversal` st's CVE-2014-3744, and an encoded backslash's climb in its fix, 0.2.5; `inject.nosqli` YApi's token injection (no CVE). The product catalog adds GeoServer, YApi, Druid and ColdFusion, and fills `{origin}` in bodies and queries. Not found by the generic checks: Adminer's CVE-2021-21311 (every release connects where it's told; only the vulnerable one shows an error page's body), Salt's CVE-2020-16846 (the API makes a directory named by the value before running it), Rocket.Chat's CVE-2021-22911 (inside a JSON string), Django's CVE-2019-14234 (a parameter's name), ShowDoc's 3.2.5 injection (a CAPTCHA per request), SkyWalking's CVE-2020-9483 (a duration in its own format first) and Tornado's CVE-2023-28370 (the root's path in the URL).
* Generic checks against real CVEs, an eighth group: `inject.crlf` finds Node.js's CVE-2016-2216 (U+560D U+560A, characters cut to CR LF, now sent in that order too), Puma's CVE-2020-5247 (a bare CR Go's HTTP client refuses to parse: the header block is read raw, and the header after the CR is the finding, firm) and Gunicorn's CVE-2018-1000164; `inject.xss` MantisBT's CVE-2018-16514 (PATH_INFO: a segment added after the site's PHP and CGI scripts, slashes kept, which pages write back as their own address); `inject.sqli` Django's CVE-2020-7471 (StringAgg's delimiter); `inject.prototype-pollution-server` deep-extend's CVE-2018-3750, hoek's CVE-2018-3728, merge's CVE-2018-16469, extend's CVE-2018-16492, merge-deep's CVE-2018-3722 (which can't be undone, as merge-deep skips the nulls: the scan says so) and assign-deep's CVE-2018-3720; and node-serialize's CVE-2017-5941, which `inject.deserialization` already found in `test/labs/deserialization`, is listed. Not reached: mixin-deep's CVE-2019-10746 (its 1.3.1 copies nothing with today's dependencies), and the JBoss invoker's CVE-2017-12149 and CVE-2015-7501 for the generic check (raw serialized bodies; `apps.jboss-invoker` finds them).
* Generic checks against real CVEs, a ninth group: `inject.redos` finds Rack's CVE-2024-25126 (a form's Content-Type with a run of spaces, a character and a semicolon, which Rack's media type split takes quadratic time over) and CVE-2023-27539 (the same run in Accept-Encoding, Rack::Deflater's quality values), both new probes on stacks that may be Ruby; `inject.cmdi` systeminformation's CVE-2021-21315 (the parameter sent as an array, name[], which a sanitizer walking its input by index passes whole: tried at intrusive once the string forms show nothing; `inject.type-confusion`'s way of sending arrays is now shared, `Point.AsArray`); `inject.sqli` SQLAlchemy's CVE-2019-7164 and CVE-2019-7548 (order_by and group_by, boolean-based); `inject.redirect` Python's http.server CVE-2021-28861; `inject.crlf` WEBrick's CVE-2017-17742 (and a bare LF Ruby 2.4.4's fix still passes); `inject.prototype-pollution-server` just-extend's CVE-2018-16489 (its advisories' fix, 4.0.0, still polluted), node.extend's CVE-2018-16491, defaults-deep's CVE-2018-3723 and merge-options' CVE-2018-3752. `inject.redos` also takes an input with a formatted number (555-0100) or a quoted value as one a pattern checks, as it took only names, `@` and `://` before: the redos lab's `/phone` and `/quote` had gone unfound. Tried and not shown: Django's CVE-2023-36053 (the validators didn't slow), negotiator's CVE-2016-10539, Werkzeug's CVE-2020-28724, Bottle's CVE-2016-9964 (its fix splits the header too on Python 2.7), Sinatra's CVE-2018-11627 (Rack encodes the token), Sequelize's CVE-2023-22578 (attributes quoted either way), and systeminformation's CVE-2020-7752.
* Generic checks against real CVEs, a tenth group: `inject.redos` finds Rails' CVE-2024-26142 (Accept: a media type, a run of spaces, then `x;`) and Rack's CVE-2022-44570 (Range on a static file the site links to: a run of digits, then `x-`), new probes on stacks that may be Ruby; a 406 is no longer taken for the server refusing a long input (it's content negotiation's answer, as Rails gives for such an Accept). `inject.redirect` resends the redirects the scan saw with a Referer naming a marker host, as a URL and as `//host/`: Koa's CVE-2025-8129 and CVE-2025-62595 (its redirect back). `inject.prototype-pollution-server` finds lodash.merge's and lodash.mergewith's CVE-2018-16487, lodash.defaultsdeep's CVE-2019-10744, deap's CVE-2018-3749, extend2's CVE-2021-23568, deeply's CVE-2019-10750 and nested-object-assign's CVE-2021-23329. Tried and not shown: systeminformation's later command injection fixes (5.6.4, 5.21.7: no array reached a shell in services, processLoad, inetChecksite or inetLatency), and Rails' CVE-2023-22792 (an app that doesn't read cookies).
* Dedicated checks for CVEs the generic checks can't reach: `apps.salt-api` (Salt's REST API, CVE-2020-25592 and CVE-2020-16846: the SSH client takes a made-up token while a malformed one is refused; nothing runs), `apps.adminer-ssrf` (Adminer's CVE-2021-21311: one sign-in with the Elasticsearch driver pointed at a page example.com answers 404 for, whose page comes back in the error), `apps.skywalking-sqli` (SkyWalking's CVE-2020-9483: a metrics query's id adds a UNION row whose computed value H2's error names), and `apps.wordpress-loginizer` (Loginizer's CVE-2020-27615, from its readme: a sign-in try counts toward its lockout, so none is made). `http.static-traversal` asks for /etc/ when a climb to /etc/passwd is refused (403): a listing of passwd, group and hosts is a finding too (serve's CVE-2018-3712).
* At `--level dangerous`, two CVEs whose proof can't be kept off what a site shares: `http.smuggling` tries HAProxy's CVE-2021-40346 (CL.0: a POST with a 270-character `Content-Length0aaa…` header name, its body a GET for a marker path that closes the connection, then a GET for the page: the second answered as the marker path, while a 250-character control isn't), and `inject.redos` sends Rails' CVE-2023-22792 (X-Forwarded-Host as a run of letters, then `..`, on a page that sets a cookie: the host a cookie with `domain: :all` is matched against; a cache could keep the response). `httpx.SendRawPipeline` reads each response to requests written at once.
* Generic checks against real CVEs, an eleventh group: `http.static-traversal` climbs with a `.` and encoded slashes first (Spring's functional web framework, CVE-2024-38816, whose check counted empty segments as directories); `inject.sqli` finds Django's CVE-2022-28346 (annotate()'s alias) and CVE-2019-14234 (a JSON key), and, with WordPress plugin routes reached, Paid Memberships Pro's CVE-2023-23488 and LearnPress's CVE-2023-6567, CVE-2024-8522 and CVE-2024-8529; `inject.redos` sends a Cookie of escaped backslashes (Python's http.cookies, CVE-2024-7592; Tornado's CVE-2024-52804) and a Forwarded header with a run of spaces (Rack's CVE-2024-26146). `apps.wordpress-fastest-cache` finds WP Fastest Cache's CVE-2023-6063 through the sign-in cookie a visitor is never set. To reach them: `discovery.wp-rest` takes plugins' routes in turn (LearnPress's dozens took the whole budget) and keeps routes refused without parameters, whose parameter `discovery.params` finds (Paid Memberships Pro's order route opens with `code`); LearnPress and Paid Memberships Pro joined the product endpoint catalog; time-based confirmation follows a sleep run several times (a payload reaching three queries), asking for less so its doubled probe stays within the timeout. A form's own limit (WordPress's comment form, 429 within 15 seconds of the last comment) no longer pauses the whole scan: a path refused alone is paused alone, and one that keeps refusing is given up on (a WordPress scan stalled over an hour; about nine minutes now), and the backoff restarts after an answer. Tried and not shown: Spring's CVE-2024-38819 (a symbolic link the scan can't know), Django's CVE-2024-42005 (PostgreSQL and SQLite built a valid query from the crafted alias), and path-to-regexp's CVE-2024-45296 (Express 4.20.0 slowed the same).
* Generic checks against real CVEs, a twelfth group: `http.static-traversal` asks a site's directories on Apache httpd for a file followed by `%3F` (mod_rewrite's CVE-2024-38475: the rule's suffix cut off, `/usr/share/common-licenses/GPL-3` served as Debian grants it), and climbs out of NocoDB's `/download/` (CVE-2023-35843), now in the product catalog; `http.forbidden-bypass` writes the first segment in upper case (Flowise's CVE-2024-31621, `/API/v1/`) and tries the API requests a rendered page's script was refused; `inject.redos` sends Rails's token authentication a run of spaces (CVE-2024-47887) and the query string letters without an `=` (CVE-2024-41128, Rails's logged parameter filtering); its growth measurement treats a page's own 4xx (a 401 for a bad token) as an answer, and a server that caps the input's length (Puma's query string) as enough below the cap; `http.host-header` finds Sinatra's CVE-2024-21510. New: `http.cors` sends a private network preflight (`http.cors.private-network`: Flask-CORS's CVE-2024-6221, allowed by default until 5.0.0, not 4.0.2 as the advisory says), and `http.range-amplification` asks a small static file for itself twenty times in one Range header (`http.range.amplified`: Rack's CVE-2024-26141, Apache's CVE-2011-3192). `apps.vite-files` reads files through `?import&?inline=1.wasm?init` and `?.svg?.wasm?init` (Vite's CVE-2025-31125, CVE-2025-31486). Tried and not shown: Koa's CVE-2025-25200 (the growth stays under 100 ms at Node's 16 KB header limit).
* Generic checks against real CVEs, a thirteenth group: `inject.prototype-pollution-server` finds setters by path, a JSON member whose sample is a property path sent five paths to `exposedHeaders` on Object.prototype (`__proto__.…`, `constructor.prototype.…`, as an array, and as arrays of arrays, which pass a check for the string): dot-prop's CVE-2020-8116, set-value's CVE-2019-10747 and CVE-2021-23440, object-path's CVE-2020-15256 and CVE-2021-23434, dset's CVE-2024-21529 and lodash's CVE-2020-8203 (`_.set`); and nested multipart field names, express-fileupload's CVE-2020-7699 (1.1.8 through `constructor.prototype`), on a budget of their own. New: `apps.wordpress-woocommerce-payments` (CVE-2023-28121: users/me answered as user 1 for `X-WCPAY-PLATFORM-CHECKOUT-USER`) and `apps.wordpress-really-simple-security` (CVE-2024-10924: its two-factor step's sign-in cookie for a made-up nonce, sent for a user no site has).
* Generic checks against real CVEs, a fourteenth group, all server-side prototype pollution: setters by path also take JSON Pointers (`/__proto__/…`, `/constructor/prototype/…`, and an array from the root: jsonpointer's CVE-2021-23807, json-pointer's CVE-2021-23820), and arrays of arrays are tried before the plain array (json-pointer gives the object a prototype of its own for `["__proto__", …]`, and later paths reached that); a body with a dotted key is sent `__proto__.exposedHeaders` as a key (flat's CVE-2020-36632, dot-object's CVE-2019-10793); a JSON Patch an `add` at each pointer (fast-json-patch's CVE-2021-4279). The path setters also show mpath's CVE-2018-16490 and CVE-2021-23438, property-expr's CVE-2020-7707, convict's CVE-2023-0163 and undefsafe's CVE-2019-10795. The prototype pollution lab's validator scans eight sites at a time (some seventy at once timed out). Not shown on its own: convict's CVE-2022-22143 (6.2.2 is found, through 6.2.3's bypass).
* The headless browser bounds each command: opening a tab (its first command, under a watchdog that cancels the tab), setting cookies, screenshots and the like fail after 30 seconds instead of waiting on a stalled Chrome for as long as the scan runs (a test run under load hung ten minutes on one).
* `inject.ssrf` sends an input no more unreachable addresses (cloud metadata) once a fetch through it times out: a PHP include waits a minute on each, holding the session's lock, and every request of the scan queued behind them (DVWA's low level lost its XSS findings to it).
* `auth.password-returned` counts a password of letters only (a lab's `password`) only where it stands as a value: an input's, a JSON string, an element's whole text; prose using the word and `type="password"` don't.
* The GraphQL and DVWA labs' expected results are current: the depth limit check's findings, and DVWA's type confusion, uploads keeping metadata, client addresses from headers, GET state changes, RFI and SSRF on its file inclusion page, and its high level's second-order SQL injection and reflected cookie.

**Reports**

* `--format pdf`: the HTML report as a PDF, with page numbers and a bookmark for each finding, printed with headless Chrome or Chromium (scripts off, nothing loaded from the network). `yawast report` renders one from a saved JSON report.

**Mutual TLS**

* Client certificates (`--client-cert`, PEM or PKCS#12, with `--client-key` and `--client-cert-password`), presented to the target's host (and `--client-cert-host`'s) by every check, gRPC included, and by the headless browser through a local proxy, so signing in and rendering work. A new check, `tls.client-cert`, records whether a site asks for one or requires it, and reports a site that takes any certificate (`tls.client-cert.untrusted-accepted`).

**Safer scanning**

* Write operations of MCP tools, gRPC methods, and JSON-RPC methods (tested at `--level intrusive`) are limited to 25 successful calls each, as other endpoints are limited to 25 records. Their calls share a path and their answers don't show a record being made, so the limit hadn't applied: a lab's write tool was called 96 times, a gRPC method 150.

## 0.16.0 - 2026-12-16

This release adds a large number of new checks, makes signed-in scans work
with nearly any sign-in, frames reports by compliance standards, and makes
scans safer to run against real applications. It also adds an HTML report
and SSH scanning.

**Reports and compliance**

* `--format html`: a self-contained report with each finding's description, impact, remediation, and full HTTP evidence.
* `--compliance` frames the report by a standard, listing each requirement yawast tests and the findings against it: `pci-dss` (PCI DSS v4.0.1), `asvs` (OWASP ASVS 5.0.0), `nist-800-53` (NIST SP 800-53 Rev. 5.2.0), `owasp-top10` (2025) and `owasp-top10-2021`, `owasp-api` (API Security Top 10:2023), and `cwe-top25` (2025).
* Every rule has a page on [yawast.com](https://yawast.com/rules/) explaining it and how to fix it, linked from SARIF. The [Levels](https://yawast.com/levels/) page shows what each `--level` runs, and the JSON report schema is published.
* `--trace FILE` records every request a scan made, and every one it held back, with the check that made it.

**Signed-in scans**

* Accounts in the config file's `auth` section, several at once, each with a role (`admin`, `user`, `guest`), used to test what one account can reach of another's (`auth.cross-account`).
* Many more ways to sign in: OAuth2 client credentials, a token printed by a command, HTTP Digest and NTLM, recorded or scripted browser sign-ins (Chrome DevTools Recorder), passkeys, TOTP second factors, magic links, two-step username-then-password forms, and credentials from 1Password.
* Lost sessions are detected and restored automatically, for form sign-ins, tokens, and single-page apps.
* `inbox:` reads the target's email (IMAP or POP3), and `register:` lets the scan create its own accounts on the site, with an authenticator app if asked, so checks that would risk your accounts use the scan's.
* `yawast mcp --config` lets agents scan as accounts the operator defines, without seeing their credentials.

**Safer scanning**

* A safety filter, at every level, holds back requests that look destructive: deleting or archiving records, signing out, changing passwords, email addresses, or settings, paying, sending invitations, installing plugins, and the like. A scan also creates at most 25 records through any one endpoint.
* `--level dangerous`, above `intrusive`, for checks that confirm a flaw by triggering it. Use it only on test systems.
* Targets that rate limit are respected: yawast waits as asked, slows down, and retries. A target that stops responding is noticed: requests stop waiting on it, and the report is marked incomplete.
* Password guessing and user enumeration stay under common lockout limits, and redirects to other hosts are noted rather than followed.

**New checks: injection**

* Out-of-band testing through an [interactsh](https://github.com/projectdiscovery/interactsh) server (`--oob`), for flaws that show nothing in the response: blind SSRF, command injection, XXE, SQL injection, code and template injection, email header injection, Log4Shell, Text4Shell, httpoxy, and JWT `jku`/`x5u` key URLs.
* Server-side request forgery without `--oob`, including cloud metadata reachable through the site, an open proxy, or Host header routing.
* New injection types: LDAP, NoSQL (MongoDB), second-order SQL, expression language, code (PHP, Node.js, Python, Ruby, Perl), XPath, XInclude, XSLT, XML, SSI and ESI, insecure deserialization, remote file inclusion, format string, CSV (formula), JSON, Content-Disposition file names, type confusion, client-side HTTP parameter pollution, server-side prototype pollution (`dangerous`), and ReDoS.
* Stored XSS (including through Markdown and BBCode), client-side template injection, client-side prototype pollution, DOM clobbering, CSS injection, link manipulation, form action hijacking, and more DOM sinks.
* More of the application is tested: cookies and headers it reads, hidden parameters (`discovery.params`), every form field, SOAP services from their WSDL (`--wsdl`), single-page apps' routes and API calls, the WordPress REST API, and OpenAPI PUT and PATCH operations (`intrusive`).

**New checks: authentication, sessions, and access**

* Account security on accounts the scan registers: account lockout (and its bypass by racing or client-address headers), password reset (token reuse and races, rate limits, missing notifications, bypassing two-factor), two-factor authentication (bypasses, code races, weak codes), email changes, registration (unverified sign-in, duplicate accounts, enumeration), account deletion, and session management.
* Default credentials for products that name one (`intrusive`), password policy against NIST SP 800-63B-4, common passwords accepted, passwords compared case-insensitively, and open redirects after sign-in.
* Sessions: fixation, sessions that outlive signing out (and the WebSockets they opened), idle timeout (`auth.idle-timeout`, opt-in), predictable or short tokens, tokens and passwords kept in browser storage, long-lived cookies and JWTs, and no sign-out control.
* Access control: signed-in pages served without the session, one account reaching another's records (in pages and APIs), API operations that don't require the credentials their OpenAPI description says, undocumented fields in API responses, mass assignment, cross-site script inclusion, an administrator's actions on users, and 403 bypasses.
* OAuth 2.0 and OpenID Connect: redirect URI validation, missing `state` and PKCE, weak grants, open client registration, and full flows signed in through the provider.
* JWTs: forged signatures, `alg: none`, embedded keys, expired tokens accepted, and about 100,000 more known HMAC secrets.
* CSRF: tokens the server doesn't validate, predictable tokens, and state changes over GET.

**New checks: server, protocol, and configuration**

* Request smuggling (CL.TE, TE.CL; `intrusive`), HTTP/2 smuggling (H2.TE and H2.CL; `dangerous`), pause-based desync, and HTTP/2 support and forbidden header fields.
* Web cache deception, open proxies, routing-based SSRF, BREACH, Optionsbleed, nginx alias traversal, writable directories (PUT), arbitrary HTTP methods, and client addresses taken from headers.
* File uploads: unrestricted upload (`intrusive`), hostile files (`dangerous`), image metadata kept, and uploads not scanned for malware (opt-in).
* WebSockets: cross-site hijacking, unencrypted `ws://`, missing or ignored authentication, credentials in socket URLs, and secrets in messages.
* GraphQL: field suggestions, exposed IDEs, batching, CSRF, and no depth limit. JSONP endpoints, and ASP.NET ViewState without a MAC.
* CORS: look-alike origins, any subdomain trusted, and `http://` origins trusted.
* Exposed files and data: Terraform state, `WEB-INF`, IDE and framework configuration, debug toolbars and logs, CGI environment scripts, default server pages, payment card numbers and security codes, secrets in API responses, sensitive data in URLs, SQL in parameters, privacy leaks to analytics and session replay vendors, and more security header and cookie checks.
* Known vulnerabilities, confirmed without harm: Apache httpd (CVE-2021-41773, CVE-2021-42013, CVE-2021-40438), Tomcat (CVE-2025-24813, CVE-2025-55752, examples app), WordPress wp2shell, Spring4Shell, React Server Components (React2Shell and two later CVEs), Vite dev servers (four CVEs), Shellshock, and PHPUnit's `eval-stdin.php`.
* `network.ports` (opt-in, the 999 most common TCP ports) reports exposed services (telnet, FTP, RDP, VNC, databases) and databases open without authentication.
* `recon.proxy` finds a reverse proxy in front of the site, and more of the stack is recognized; checks for a product's vulnerabilities run only where the site shows that product and a vulnerable version.

**SSH and TLS**

* `yawast ssh <host[:port]>`: an SSH server's software and known vulnerabilities (including regreSSHion and Terrapin), weak algorithms, host keys, sign-in methods offered, and SSHFP records, without signing in.
* TLS: a grade (SSL Labs' rating guide), client simulation for 13 real clients, a remediation plan, a certificate calendar, root store checks for Apple, Chrome, Microsoft, Android, and Java, Encrypted Client Hello, STARTTLS injection, ALPACA, ticket key sharing, and findings named for the attacks they enable.
* `yawast tls` takes several targets, detects the STARTTLS protocol, and speaks LMTP, NNTP, ManageSieve, MySQL, RDP, and MS-SQL. `--tls-hosts all` checks every host the application uses, and older servers with only legacy TLS can be scanned.
* `--ct-watch` (opt-in) lists the host's certificates in Certificate Transparency logs.

**Other**

* `--profile app` tests only the application, leaving out TLS, DNS, and other deployment checks.
* Restored from yawast-ng: `network.ports`, `http.methods.probe`, and `http.hsts.preload` (opt-in), DNS details (DNSKEY sizes, SRV records), and the earlier default User-Agent.
* Browser checks run in parallel and finish much sooner.
* Releases carry build provenance, which the GitHub Action verifies.
* Many fewer false positives across the injection, session, and stack checks.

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
