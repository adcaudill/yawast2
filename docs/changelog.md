---
layout: doc
title: Changelog
permalink: /changelog/
description: What changed in each version of yawast.
---

<!-- Generated from CHANGELOG.md by scripts/update-site-data.sh; edit that instead. -->

## 0.17.0 - In Development

**New checks**

* JSON-RPC services (`http.jsonrpc`): finds them at the target, common paths, `--jsonrpc`, or in the site's own calls, and reports services whose open RPC gives control (Ethereum clients, aria2, Kodi, Bitcoin Core, Transmission), methods that answer without credentials or with a made-up token, published method lists, error details, and CORS. Methods are tested by the injection checks: read-only ones at every level, others at `--level intrusive`, destructive ones never; `--jsonrpc-exclude-methods` holds back more.
* gRPC services (`http.grpc`): native gRPC and gRPC-Web, at the target, with `--grpc`, or in the site's own calls. Reports server reflection, cleartext transport, exposed admin services, methods that answer without credentials, error details, gRPC-Web CORS, gateways that expose methods as JSON around the server's authentication, and, at `--level intrusive`, raised message-size limits. Methods' fields are tested by the injection checks, with the schema from reflection or `--grpc-proto`; `--grpc-exclude-methods` holds methods back.
* SAML sign-in (`auth.saml`, `--level intrusive`, with an account that signs in through the identity provider): reports a service provider that accepts unsigned or self-signed responses, signature wrapping, a NameID cut at a comment, or a replayed response.
* MCP servers (`http.mcp`): finds Model Context Protocol servers and reports use without credentials, weak or predictable sessions, missing Origin checks, broken OAuth metadata, instructions hidden in tool descriptions, escape sequences in tool output, and tools that change mid-scan. Tools' arguments are tested by the injection checks (destructive tools never); `--mcp` names servers, `--mcp-exclude-tools` holds tools back.
* Known secrets: cookies signed or encrypted with a secret from documentation or example configuration, checked offline (`http.known-secrets`: Express, Laravel, Rails; `http.flask-session`: Flask, Apache Superset's CVE-2023-27524, Apache Airflow's CVE-2020-17526), ASP.NET ViewState signed with a published `machineKey`, and Symfony fragments signed with a known `APP_SECRET`.
* CORS private network access (`http.cors.private-network`): a site that lets any origin reach it on its users' private network (Flask-CORS before 5.0.0, CVE-2024-6221).
* Byte range amplification (`http.range-amplification`): a server that answers many overlapping ranges with the whole file each time (Rack's CVE-2024-26141, Apache httpd's CVE-2011-3192).
* Second factor bypasses: `auth.mfa-bypass` stops at the prompt for a code (an authenticator's, an emailed one, or a passkey) and tries pages and API calls with what the password alone gave the browser, at every level and with the accounts you give the scan. At `--level intrusive`, on accounts it registers, `auth.totp` and `auth.email-code` also try a code step with no code or another account's, ways in that take the password alone (HTTP Basic, an API's sign-in, the OAuth password grant, XML-RPC, an emailed link), changing the second factor before giving it, remembered devices, limits on wrong codes got around, old recovery codes, and emailed codes used twice, in another sign-in, or shown in the site's own answer.
* Stored values shown later (`inject.stored-later`, `--level intrusive`): looks at the site's pages once more at the end of the scan, for stored XSS and second-order SQL injection that show only after approval, or when a job runs.
* Limits only the client has (`logic.client-limits`, `--level intrusive`): sends forms and JSON requests with values just past the limits their HTML, script, or OpenAPI description sets, and reports those the site stored or counted, shown on its pages afterwards: negative quantities, lower prices, dates out of range, choices never offered, read-only fields changed, and longer texts. The limits only a script has are found by trying the form in headless Chrome with its requests held (`discovery.form-limits`).
* API calls read from scripts (`discovery.script-api`): the calls a site's scripts build, from their code (route helpers, services' bases and the resource names their subclasses pass, minified router helpers, bases set at run time), in the scripts the pages load and the chunks they load later. The GETs the crawl and render didn't reach are fetched signed in, with the app's own request headers and an id seen on the same route, and those that answer are tested like any page: an administrator's endpoints (Mattermost's `/api/v4/config`, Nextcloud's `/ocs/v2.php/cloud/groups`), OpenProject's `/api/v3` resources, LiteLLM's management API. Calls that write, and GETs whose path names an action, are listed (`api.script-calls`), never sent.

**Known vulnerabilities**

Each is proved without harm; the most intrusive only at `--level dangerous`.

* Apache: Airflow (CVE-2020-13927, CVE-2020-11978), ActiveMQ (CVE-2023-46604, CVE-2024-32114, CVE-2016-3088 at `--level intrusive`, CVE-2026-34197 at `--level dangerous`), APISIX (CVE-2020-13945, CVE-2022-24112) and its Dashboard (CVE-2021-45232), Druid (CVE-2021-25646, CVE-2023-25194), Flink (CVE-2020-17519, CVE-2020-17518), HugeGraph (CVE-2024-27348, CVE-2024-43441), OFBiz (CVE-2023-51467, CVE-2020-9496, CVE-2023-49070, CVE-2024-38856, CVE-2024-45507), Shiro (CVE-2020-1957, CVE-2010-3863), SkyWalking (CVE-2020-9483), Solr (CVE-2024-45216, CVE-2021-27905), Unomi (CVE-2020-13942), OFBiz's viewdatafile (CVE-2024-45195), Spark (CVE-2022-33891), Struts 2 (S2-016, S2-032, S2-045, S2-057, S2-061; and uploads, S2-066 and S2-067, at `--level intrusive`), and Tomcat's Ghostcat (CVE-2020-1938).
* Java platforms: Jenkins Script Security (CVE-2019-1003029, CVE-2019-1003000), Liferay Portal (CVE-2020-7961; CVE-2024-25608's open redirect and the reflected XSS of CVE-2025-4388 and CVE-2025-4576), Mirth Connect (CVE-2023-43208), GeoServer's Jiffle (CVE-2022-24816), Spring Cloud Function (CVE-2022-22963), Spring Cloud Gateway (CVE-2022-22947), Spring Cloud Config (CVE-2020-5410), Spring on Jetty (CVE-2025-41242), Jetty (CVE-2021-28164, CVE-2021-34429, CVE-2021-28169), JBoss (CVE-2017-12149, CVE-2015-7501), WebLogic (CVE-2020-14882, CVE-2017-10271; with `--oob`, CVE-2020-14883 and CVE-2019-2725), GlassFish (CVE-2017-1000028), the H2 console (CVE-2022-23221, CVE-2018-10054, CVE-2021-42392), Jenkins (CVE-2024-23897), TeamCity (CVE-2024-27198, CVE-2024-27199, CVE-2023-42793; from the version, CVE-2026-63077 and CVE-2026-136858), Nexus Repository (CVE-2024-4956, CVE-2019-7238), Openfire (CVE-2023-32315), Nacos (CVE-2021-29441, CVE-2021-29442), Elasticsearch (CVE-2014-3120, CVE-2015-1427, CVE-2015-3337), GeoServer (CVE-2024-36401, CVE-2023-25157), XWiki (CVE-2025-24893, CVE-2024-31982, CVE-2024-21650), Metabase (CVE-2023-38646, CVE-2021-41277), ColdFusion (CVE-2023-26360), DataEase (CVE-2024-56511, CVE-2025-49001, CVE-2025-32966), JimuReport (CVE-2023-4450), WSO2 (CVE-2022-29464, at `--level intrusive`), H2O-3 (CVE-2023-6038, CVE-2024-5550), MinIO (CVE-2023-28432), and JFrog Artifactory (CVE-2026-42018's anonymous token; CVE-2026-42016 and CVE-2026-82329 from the version it reads).
* PHP and web applications: PHP-CGI (CVE-2012-1823), the PHP 8.1.0-dev backdoor, ThinkPHP 5 (CVE-2018-20062), Drupal (CVE-2014-3704, CVE-2018-7600, CVE-2019-6340, CVE-2026-9082, CVE-2026-154269), Joomla (CVE-2017-8917, CVE-2023-23752), ownCloud (CVE-2023-49103, CVE-2023-49105), Adminer (CVE-2021-21311), Cacti (CVE-2022-46169), Craft CMS (CVE-2023-41892, CVE-2025-32432, CVE-2024-56145), CouchDB (CVE-2017-12635, at `--level intrusive`), Cockpit CMS (CVE-2020-35847, CVE-2020-35846), GLPI (CVE-2022-35914), Zabbix (CVE-2022-23134), Icinga Web 2 (CVE-2022-24716), Webmin (CVE-2019-15107), GitLab (CVE-2021-22205, CVE-2026-85706), and WordPress plugins: Kubio (CVE-2025-2294), WP Fastest Cache (CVE-2023-6063), WooCommerce Payments (CVE-2023-28121), Really Simple Security (CVE-2024-10924), NotificationX (CVE-2024-1698), WooCommerce (CVE-2021-32790), and Loginizer (CVE-2020-27615, by version).
* Node.js, Python, and others: Next.js's middleware bypass (CVE-2025-29927), Vite's dev server (CVE-2025-30208, CVE-2025-32395, CVE-2025-31125, CVE-2025-31486), Node.js (CVE-2017-14849), Rails Sprockets (CVE-2018-3760), aiohttp (CVE-2024-23334), Gradio (CVE-2024-1561, CVE-2023-51449, CVE-2024-1728), Langflow (CVE-2025-3248, CVE-2026-0770, CVE-2026-33017 at `--level intrusive`), Rocket.Chat (CVE-2021-22911), GitList (CVE-2018-1000533), Spring Data REST (CVE-2017-8046), ComfyUI-Manager (CVE-2025-67303), n8n (CVE-2026-21858), Budibase (CVE-2026-31816), nginx-ui (CVE-2026-27944), Ray (CVE-2023-6021, CVE-2023-48022), NextChat (CVE-2023-49785), LobeChat (CVE-2024-32964, CVE-2024-47066), Gotenberg (CVE-2026-40281), OpenTSDB (CVE-2020-35476, CVE-2023-25826), ntopng (CVE-2021-28073), MLflow (CVE-2023-2780, CVE-2023-2356, CVE-2023-1177), kafka-ui (CVE-2023-52251), Ollama (CVE-2024-39719), SonarQube (CVE-2020-27986), nginx's range filter (CVE-2017-7529), uWSGI (CVE-2018-7490), Supervisor (CVE-2017-11610), InfluxDB (CVE-2019-20933), Grafana (CVE-2021-43798, CVE-2025-4123, CVE-2024-9264 with the scan's credentials), calibre (CVE-2024-6781), Appweb (CVE-2018-8715), the Salt API (CVE-2020-25592, CVE-2020-16846), and mongo-express (CVE-2019-10758).
* Grafana's snapshots without a login (CVE-2021-39226).
* AI and notebook tools: LiteLLM's proxy (CVE-2026-42208, CVE-2026-59822, CVE-2026-42271), marimo (CVE-2026-39987), GPUStack (CVE-2026-102895), MONAI Label (CVE-2026-133968, at `--level intrusive`).
* Others: ManageEngine Password Manager Pro, PAM360 and Access Manager Plus (CVE-2022-35405, a junk object to /xmlrpc's deserialization), ManageEngine ServiceDesk Plus (CVE-2021-44077, CVE-2021-37415 and CVE-2019-8394 from the build), Magento and Adobe Commerce (CVE-2024-34102, CosmicSting, with `--oob`), Atlassian Bitbucket (CVE-2022-36804's archive argument injection, timed), CVE-2026-21589's web resource traversal in Jira, Confluence and Bitbucket (reading their deployment descriptors), Atlassian Jira (CVE-2021-26086, reading web.xml; CVE-2019-11581 when the contact form is on), Atlassian Confluence (CVE-2023-22527's template injection, with a computed header; CVE-2021-26085's /s/…/_/;/ file read; CVE-2023-22515, CVE-2023-22518, CVE-2022-26134, CVE-2021-26084 and CVE-2019-3396 from the version), SmarterTools SmarterMail (CVE-2025-52691, CVE-2026-23760 and CVE-2026-24423 from the build), Fortra GoAnywhere MFT (CVE-2025-10035 and CVE-2023-0669 from the version), Fortinet FortiWeb (CVE-2025-64446's API path traversal to fwbcgi), Ivanti Virtual Traffic Manager (CVE-2024-7593's admin wizard bypass), CrushFTP (CVE-2025-31161's AWS4 header, proven at `--level intrusive` and signed out; CVE-2025-54309 from the build date), PaperCut NG/MF (CVE-2023-27350's setup wizard bypass, certain; CVE-2023-27351, CVE-2026-81578 and CVE-2026-82078 from the release), Plex Media Server's Plex2Shell chain (CVE-2026-96652's timeline SSRF, certain with `--oob`; CVE-2026-96654, CVE-2026-96655 and CVE-2026-96656 from the version), Zabbix's SAML session forgery (CVE-2022-23131, at `--level intrusive`), GitLab's CI Lint API (CVE-2021-39935), Kestra (CVE-2026-49869), Metabase (CVE-2026-72898), Kibana's Timelion (CVE-2019-7609, firm), GeoServer's service rules (CVE-2026-129243), Rejetto HFS 3 (CVE-2026-61500, firm).
* WordPress: core's page template inclusion (CVE-2026-87902); plugins File Manager (CVE-2020-25213) and Social Warfare (CVE-2019-9978, certain with `--oob`); Joomla's JCE editor (CVE-2026-48907).
* Routers, NAS and access points: D-Link routers (CVE-2015-2051, CVE-2018-6530, CVE-2019-17621, CVE-2019-16920, CVE-2021-40655, CVE-2024-0769), D-Link NAS (CVE-2024-3272, CVE-2024-3273, and CVE-2020-25506, proven at `--level intrusive`), NETGEAR (CVE-2016-6277, CVE-2016-1555, CVE-2017-5521, and CVE-2017-6077 and CVE-2017-6334 when signed in), TP-Link (CVE-2023-1389, at `--level intrusive`; `http.static-traversal` finds CVE-2015-3035), ASUS (CVE-2021-32030), TRENDnet (CVE-2015-1187), Tenda (CVE-2020-10987, CVE-2018-14558) and DrayTek Vigor (CVE-2020-8515, and CVE-2020-15415 at `--level intrusive`), each validated on the vendor's own firmware; and Ubiquiti's UniFi OS (CVE-2026-34908, CVE-2026-34909, CVE-2026-34910), Unraid (CVE-2020-5849, CVE-2020-5847) and DrayTek's VigorConnect (CVE-2021-20123, CVE-2021-20124).
* Microsoft OMI, the WS-Management service of Azure's Linux agents (CVE-2021-38647, OMIGOD); a target that answers only WS-Management is now scanned.
* Versions are now read from Airflow, Druid, OFBiz, Spark, Superset, Grafana, Jetty, aiohttp, and Nexus, for outdated-software findings.

**Better detection**

* A scan no longer empties a file that the application opens for writing. Where a parameter named the file to write, and the application ran as root, the path traversal check's `/etc/passwd` payload could empty the server's `/etc/passwd`. It now asks for `/proc/version`, which writing can't change, and names `/etc/passwd` only where nothing suggests the application writes.
* Path traversal is found where the file's content is written as HTML entities, where the answer only tells whether a file exists (`inject.path-traversal.exists`), and where the application creates the file it's given (`inject.path-traversal.write`, at `--level intrusive`, which leaves a few empty files in `/tmp`). Inputs whose name doesn't suggest a file are tested too, with two requests.
* Forms that a page's script sends are tested as the script sends them, at `--level intrusive` (`discovery.scripted-forms`): yawast presses their button in headless Chrome with every request held, and tests the headers, cookies, and parameter names the script fills in, beside the parameters.
* The cookies and headers that a form's answer depends on are tested, not only those a page depends on (`discovery.inputs`), and up to 100 pages are tried instead of 25. A cookie the application URL-decodes gets its payloads encoded.
* Command injection is found where the value is the whole command, run without a shell. Reflected cross-site scripting is found where the application drops the value's last character.
* Cookies set only by a form's answer are checked for missing attributes (`http.cookies.later`).
* The crawl reaches more of an application within its page limit (`discovery.crawl`): pages not seen yet come before more of the same page sorted, filtered, or for print, and pages that only a script's data lists, such as a menu it draws, are followed. OpenEMR's whole menu was missed before.
* Signing in works where a dialog opens over the form and takes the keys: yawast checks that what it typed arrived, closes the dialog, and types again.
* The checks whose findings matter most (SQL injection, cross-site scripting, then path traversal, command injection, and templates) start first, and with `--max-time` they finish, forms included, before the rest begin.
* A request that breaks the scan's own session no longer spoils what follows. Some applications keep a parameter's value in the session, and a payload there made every later page an error (OpenEMR's `site`), or ended the session time after time. yawast now notices, signs in again, finds the parameter, and tests its other values signed out. The report names it.
* A page that takes very long to answer, time after time, is given up on, and the report says so. One such page could hold up the rest of a scan.
* A parameter is tested on each screen that the query picks, by bare words (`controller.php?document&view`, `?document&list`) or an action or page name (`card.php?action=edit`, `index.php?page=users`), not only on the first one found.
* Tests of a query parameter keep the rest of the query as it was linked, its order and words without a value included. Applications that read the query by position (OpenEMR) answered every test with an error.
* SQL injection is found in an input whose empty value already breaks the query (a list without options, in `IN ()`): it is tested from a number instead.
* SQL injection is also looked for from a parameter's other values that the site links to, where the one tested leads to a page without the query (Dolibarr's CVE-2024-5315).
* Form tests are sent with the address of the page the form is on (`Referer` and `Origin`), as a browser sends them. Some applications refuse a form without them, a few with a page that looks like success (Dolibarr), and then no injection check reached the form's fields.
* Forms sent by a link rather than a button are pressed too (`discovery.scripted-forms`), and the hidden fields that a form's script sets are sent as it sets them (OpenEMR's reports, which do nothing without one).
* A list in a form that starts on a blank entry gets its first real option whatever the blank's value (`-1` or `0`, not only an empty one), so the form is accepted. Forms that edit a record keep its choices.
* A code that a form numbers its record with (a customer's `CU2612-0003`), and an API key it creates, are new in each request, instead of being refused as used after the first.
* A form is no longer sent with its Cancel button when another button, even one without a name, sends it.
* Links that change an application's settings when followed (`action=setmod`, `action=setgeneraterule&value=none`), that change or remove what an account may do (`action=delrights`), or whose confirmation is already given (`action=reset&confirm=yes`), are left alone unless `--destructive` is given. Before, scans of Dolibarr changed its settings.
* Records a scan edits are put back in more cases. On a site that refuses a form without its page's address (`Referer`), such as Dolibarr, edits were accepted and the requests that undo them refused, unnoticed; they're now sent as the page sends its form, and a refusal is reported. A form that edits a record is recognised by the record it names, not only by its address, and the forms a browser was seen sending are treated the same way. A value that a site won't put back (Dolibarr ignores an empty payment number) is reported.
* Lists that take several values are sent with all that are selected, or left out when none is, as browsers do. Before, a test of an edit form could drop a record's other tags or add one nobody chose, and NetBox refused the form, so its fields weren't tested. A ticked box without a value is sent as `on`, not empty.
* A page whose edit form shows an unsaved draft (BookStack) is saved with its own text. It took a test value from its draft as its name and moved to another address, where later checks didn't test it.
* Reflected XSS in a form that shows a value again only when it's refused (Dolibarr's new customer) is no longer missed when the code the scan made up for the first probe happens to be taken.
* A scan no longer stands still for good, past `--max-time` too, when its session breaks during the tests of an edit form.
* The hidden parameter, CSRF, upload, and XXE checks send a form that edits a record with the record's own values, not filled in as a new one.
* A form that saves many existing records at once (OpenEMR's lists and clinical rules), a site-wide settings page (`edit_globals.php`), WordPress's widgets, and a link that adds or removes on a permissions page are left alone unless `--destructive` is given.
* An input with a type that browsers don't know (`type="entry"`) is tested as the text field it is.
* Reflected cross-site scripting is found where a page writes the value in two similar places and encodes only the first.
* Reflected cross-site scripting is also looked for in the form an application shows again when a required field is missing, or when the record exists already: a form with everything filled in is accepted, and redirects without showing the value.
* Reflected cross-site scripting is found where the application drops any value with a double quote in it, and the value otherwise appears both encoded in a link and unescaped in the page.
* A request header that an application's layout writes unescaped into every page (`inject.xss.reflected`) is one finding that lists the other pages, not one for each page.
* JWT forgeries are tested on applications that sign in with a bearer token. The scan's real token was put in their place, so none was tested, and a signature check could be reported as missing.
* Slow regular expressions (`inject.redos`) are confirmed by timing the slow and the plain input in turns, so a server busy for a while isn't reported.
* Blind SQL injection on Oracle and SQLite, which have no sleep, is confirmed by whether heavy queries take longer than light ones over two rounds, not by exact seconds.
* A parameter that many pages write into their links unencoded is one finding (`inject.hpp.client`) that names the other pages, instead of one for each page.
* NoSQL and XPath injection findings show how the answers differed.
* Requests to an API described by OpenAPI use values the API accepts (`discovery.api-values`): records its own lists hold in place of made-up IDs, and values its errors ask for in place of refused ones. Before, many calls failed on a made-up record before the input under test was read. Requests that change a record are moved only to one the scan made, never to one found in a list; without one, they keep the description's sample ID, as before. Fields within objects are corrected where the error gives their place, a field that refers to another record (`labelId`) gets the ID of one, and a change starts from what the record holds. Bodies that are a list of records are corrected too.
* Fewer requests that can't find anything: an address that refuses every value gets a short set of the slowest checks' payloads, as does an input that takes only a UUID (the report names them; sign-ins, headers, and paths still get them all), SQL, NoSQL, and LDAP injection payloads that need a character the input removes aren't sent, and once an address shows one database's errors, the others' delays aren't tried there. `--stack off` sends everything.
* Symfony, FastAPI, Spring Boot, NestJS, and ASP.NET Core are recognized from their forms' fields and JSON errors. Symfony applications no longer get payloads for Python, Ruby, and other languages.
* Setting up an authenticator app reads every QR code: about one in fourteen couldn't be read, so on a site that shows the secret only that way, the second factor went untested.
* The safety filter holds fewer ordinary forms. An administrator's own pages aren't taken for the administration area because of a name like `scanadmin`; a form with a destructive button beside a plain one is sent with the plain one (Gitea's Comment, beside Close Issue); and a setting of who may see a record, or a device's role, is left alone by itself, with the rest of its form tested. What's held as part of the administration area is named in each check's notes.
* An administration area's forms that add content (a post, a tag, a customer, a comment) are tested, signed in as an administrator. Those that edit, or that set up the site, are still held.
* Tests of stored values leave an edit form's boxes and choices as the page shows them. They ticked every box, which could force a new password on the scan's own account (Kimai's profile) and send the rest of the scan to that page.
* The name an existing account signs in with isn't changed in a form that edits the account: signed in as an administrator, a scan renamed other users (`--destructive` tests it).
* An edit form whose fields are all empty is recognized as one, and its record put back.
* Fewer false positives: XPath injection from a field's length limit, and second-order SQL injection from a color or digest made of the stored value.
* Stored cross-site scripting testing puts the records it edited (a profile, a page) back at the end of the scan; it left its text in them.
* Forms that create records are tested in full: a scan no longer stops testing one after 25 records, which left half the tests of some applications' forms unsent. **A scan at `--level intrusive` can now leave thousands of records behind**, so scan a test copy; `--max-records` sets a limit, and the report then names the forms and checks it cut short.
* Pages made during the scan are looked at a kind at a time when finding where stored values are shown, so thousands of new records don't hide the one page that shows a value unescaped (a page's revision history).
* Blind cross-site scripting (`inject.xss.blind`, `--level dangerous` with `--oob`): a script stored through each input, and sent in the headers applications log, reports the page it runs on when someone opens one the scan can't see, such as a support queue or a log viewer. It asks for an image and does nothing else. Edited records are put back at the end of the scan.
* With `--oob`, a DNS lookup that comes first (a mail gateway's) no longer hides what reaches the same host later, and an inbox on the out-of-band server reads every message sent to an address, not only the first.
* Stored XSS is no longer missed at random where a filter takes out a script element and the markup around it: each kind of markup that runs script is tried alone before a field counts as filtered.
* A sign-up whose form went away while the scan filled it again counts as made, so the account is used.
* A form that edits a record is put back once an input's tests are done, in place of after every value, so a scan sends fewer writes. It's still put back at once after a server error, when a value moves the record, and before the same value or the record's own is sent. The checks that read the page an edit leads to now see the value they tested there; it had been put back by then.
* Where stored values are shown is found for up to 150 forms and requests, from 50, and stored XSS tests as many.
* Two forms that edit the same record are put back in the right order, so neither's marker stays.
* Stored XSS in a field that keeps formatting (a wiki's pages) is reported only when something that runs script is kept too: an event handler, a `javascript:` link, a script element, or a frame with its own document. Where a filter takes them all out, a note names the field instead.
* Where a record's address is made of its name or title (BookStack's pages, books, and shelves), a test's value there moved the record: it wasn't put back, and every later test of its form was answered 404. Records are now put back at their new address, those edited through forms that upload a file too, and a check's notes list any that couldn't be.
* Stored XSS is found where another account sees it (a customer's message in an administrator's queue, with a second account given), and where a page's script draws it from an API's answer. Second-order SQL injection is looked for on the other accounts' pages too. Where each input's value shows is found once and shared, instead of each check searching the site by itself.
* Signed in as an administrator, the account's own pages linked from the site's menu (Gogs: its repositories, issues, and profile) are no longer taken for the administration area, which had left their forms untested.
The generic checks now find many more real-world flaws on their own, without a product-specific check:

* Forms and API requests are filled in with values that fit what the page or the API's description asks for (ranges, patterns, lengths, dates, lists without a default choice), and with values the page's script accepts, so tests get past validation.
* A request the server's database undid because another one got there first (an optimistic lock, a deadlock, a locked SQLite file) is sent again, so checks running at the same time don't hide each other's findings.
* Checks that store something (forms, API writes) now wait until every attack check has finished its read-only tests, then go one at a time. Before, checks that started later compared pages while others were changing them, and two could post to the same record at once, which hid findings or made false ones.
* SQL injection: identifiers as well as values (column aliases, JSON keys, ORDER BY), databases that only show an error, and time-based tests where a payload runs more than once; found in Django, SQLAlchemy, Zabbix, Cacti, Joomla, SkyWalking, Casdoor, and WordPress plugins (WP Google Maps, Paid Memberships Pro, LearnPress, Secure Copy Content Protection, Perfect Survey, Documentor, RSVPMaker, Simple Link Directory, Web Directory Free, Personal Dictionary, WP Hotel Booking, Ubigeo de Perú, Page View Count, Asgaros Forum).
* Static file traversal (`http.static-traversal`, new): files outside a web root through the many ways servers mis-decode `../` (Apache httpd, Apache mod_rewrite's CVE-2024-38475, aiohttp, uWSGI, Node.js, st, serve, Nexus, GlassFish, Jetty, Gitblit, Spring, TP-Link routers), and through directories of recognized products (Grafana, Flink, Elasticsearch, NocoDB, Ray's dashboard, Node-RED's dashboard) and those only a rendered page loads (Streamlit's components).
* Crawling: the page a script redirects to (`location.replace` and the like) is followed, as many devices' front pages are nothing else.
* Access rule bypasses (`http.forbidden-bypass`): more path tricks (Shiro, including CVE-2020-11989, CVE-2020-13933, and CVE-2020-17523; TeamCity, Spring Security, Flowise), redirects to sign in counted as refusals, and the API calls a single-page application's pages are refused.
* Open redirects: redirects built from the path (`//host`), directory redirects, and "redirect back" through the Referer (Tomcat, serve-static, aiohttp, fastify-static, Python's http.server, Jupyter, Django, Koa).
* ReDoS: the headers and inputs Ruby, Python, and Rails frameworks parse (Content-Type, Accept, Accept-Encoding, Range, Cookie, Forwarded, token authentication, the query string), covering Rack, Rails, Python, and Tornado CVEs; `--level dangerous` adds X-Forwarded-Host.
* Server-side prototype pollution (`--level dangerous`): `__proto__` in JSON bodies, paths handed to setter libraries (dotted paths, arrays, JSON Pointers), dotted keys, JSON Patch, and nested multipart field names, covering more than thirty npm library CVEs (lodash, dot-prop, set-value, object-path, flat, fast-json-patch, express-fileupload, and others).
* Cross-site request forgery: a JSON API that relies on its cookie and also takes the JSON sent as `text/plain`, as any site's form can send it, is reported (`http.csrf.json-as-text`; FastAPI's CVE-2021-32677).
* Command injection on images without a shell (Chainguard, distroless): a page whose shell command fails because the image has no shell is reported (`inject.cmdi.no-shell`), firm when the error shows the input in the command line; nothing can run, but the same code is command injection on an image with a shell.
* Others: command injection (systeminformation, Webmin, Spark, Ray, the sign-in of D-Link's DNS-320, CVE-2019-16057), template and expression injection (Struts 2, Spring Security OAuth; Express pages rendered with the query string as their data, which sets EJS's and Pug's options), XXE (Solr; GeoServer's GetMap SLD body, CVE-2025-58360; and XOP includes in SOAP requests sent as MTOM, Apache CXF's CVE-2022-46364), SSRF (WebLogic, GeoServer, Druid, Jellyfin), header injection (Node.js, Puma, Gunicorn, WEBrick, uvicorn), XSS through PATH_INFO (MantisBT), deserialization (fastjson, WebLogic, OFBiz, XStream's CVE-2021-29505 with `--oob`), Spring Data Commons' property paths (CVE-2018-1273), ImageMagick reading the file an uploaded image names (CVE-2022-44268), uploaded images that run commands in the processor (ImageTragick; Ghostscript's CVE-2018-16509, CVE-2018-19475, CVE-2019-6116), upload names ending in a newline that Apache runs as PHP (CVE-2017-15715), PHP's imap_open handing a host's -oProxyCommand to rsh (CVE-2018-19518, with `--oob`), path traversal (phpMyAdmin, Metabase, ColdFusion, Duplicator, Simple File List, GoCD, mini_httpd's empty Host), host header injection (Sinatra), and, at `--level dangerous`, HAProxy's request smuggling (CVE-2021-40346).
* CGI programs whose environment comes from the request's parameters (`http.cgi-env`, new: GoAhead's CVE-2017-17562).
* Static file traversal: `/.%0d./` (Nostromo's CVE-2019-16278); validated on Rails' globbing routes (CVE-2014-0130).
* File upload: an image processor that fetches the URLs an image names (ImageMagick's CVE-2016-3718, `http.upload.image-fetch`, with `--oob`).
* CORS: a server answering `*` with credentials is asked again with a cookie, as a signed-in browser asks: Starlette's and FastAPI's middleware, allowing any origin with credentials, reflect the origin then (`http.cors.origin-reflected`); on Langflow, whose defaults are this, the finding names CVE-2025-34291.
* File probes: JBoss's status servlet (`http.files.jboss-status`, CVE-2010-1428).
* Access rule bypasses: the HEAD method past constraints that name GET and POST (JBoss EAP's JMX console, CVE-2010-0738); a public path in the Host header, which Starlette before 1.0.1 builds request.url from (CVE-2026-48710, "BadHost": FastAPI and Starlette applications).
* Discovery: recognized products' known endpoints are tested, WordPress plugins' REST routes and the parameters they need are found, and the checks above work from the site's root with no start URL.

**Reports**

* `--format pdf`: the HTML report as a PDF, with page numbers and a bookmark per finding, printed with headless Chrome or Chromium. `yawast report` renders one from a saved JSON report.
* Findings that compare answers (boolean and second-order SQL injection, LDAP conditions, code injection by syntax) list the lines that differed, taken from the whole answers (`evidence.diff`), in the JSON, text, and HTML reports.
* Requests the target refused as too many are counted by route (`stats.throttled_routes`), and the text summary says how many. Schema 1.8.0.

**Outdated software**

* Versions are judged by when support for each release line ends, from [endoflife.date](https://endoflife.date/) and projects' own release tags. Findings say when it ended, or will (`end_of_life`), and a line that ends after yawast was built is reported from that day on.
* New: IIS 8.5 and older are reported as unsupported, as the Windows versions they're part of are; so is WordPress before 4.7, which no longer gets security fixes; and Sonatype Nexus Repository's versions are judged. WordPress 7.2 is known.
* The data is part of yawast now, refreshed twice a week, in place of the current_versions repository, which is retired. A file given to `--versions` needs the new format, that of `internal/versions/software.json`; `--versions latest` gets the newest. A report's data source is named `software-versions`, with its date. A scan notes data more than 90 days old.

**Privacy**

* `privacy.leaks` accepts the site's cookie banner, so analytics, session replay, and ad pixels that wait for consent load and are tested. Before, a site that asks first looked clean. It presses only a button that accepts, on about 20 consent tools and in a dozen languages, and never one in a box with fields to fill in. The report says what it accepted (`privacy.consent`), and notes a banner it couldn't. A scan compared with an older baseline may show new findings.

**Faster scans**

* A check that waits for an email, a one-time code, or a timer gives its place to another meanwhile, and each check starts as soon as those it depends on are done, rather than with the next group.
* Checks that test accounts of their own (two-factor authentication, password reset, the account lifecycle, the idle timeout) run beside the checks that attack the site, not after them. What could get the scan's address refused (wrong passwords and codes by the dozen) still comes last, and timed tests still have the site to themselves.
* The two-factor tests use three accounts at once, registered for them, instead of waiting for the next code of one. That is up to two more accounts left on the site, which the report names.
* Accounts are registered at the same time, and a site that sends no confirmation email is waited for once.
* The report says how long no check was at work, and what the scan was waiting for (`stats.idle_seconds`, `stats.idle_for`); the text summary does when it's a tenth of the scan or more.
* `--concurrency 1` still runs one thing at a time.
* The heaviest injection checks (SQL injection, XSS, command injection, template injection, path traversal) test several inputs that only read at once, when no other check needs the place. Forms that store something are still tested one at a time.
* Signed in, tests that only read each get a session of their own, up to `--concurrency`: many sites, PHP's among them, answer one request of a session at a time. The scan's account signs in a few more times for it. Where that would end the scan's session, or needs a one-time code, the scan stays in one session.
* Looking for database errors in answers takes a tenth of the time.

**Signed-in scans**

* Accounts by invitation (`register: {invite: true}`): on a site where nobody can sign up, as with most corporate applications, an account you give (an administrator's, or another that may) invites or adds the scan's own users, and yawast takes the invitations up: the emailed link, a link shown to pass on, or the password given, changed at the first sign-in if the site asks. The new accounts get an ordinary role, never an administrator's unless you name it. Everything that tests registered accounts then works there too.
* A sign-in or sign-up the site takes more than a moment to answer (a busy server) is waited for, up to 15 seconds, instead of being read as refused.
* A form filled in again on a page that keeps its fields' values itself (React's) no longer sends the old text and the new together, so a second password or address is tried as it was meant.
* A sign-up form with a "Confirm password" field that the site refused is no longer taken for the sign-up's next step, and sent again unchanged.
* A session is still recognized as signed in when the page that tells changes during the scan (a list of recent activity): on such sites, two-factor, password change, and session tests missed findings.
* A sign-up the site fails for a trouble of its own (a database locked under the scan's load) is tried again, later, as someone new: one such failure no longer leaves the account lifecycle untested.
* `form.admin_url`: an administration with its own sign-in page (Joomla's `/administrator/`) is signed in to as well, with the same credentials, and crawled and tested.
* The search for an account's settings opens menus and dialogs (an avatar's menu, a settings dialog's Security tab, "Edit" beside a password, WordPress's "Set New Password"), tries a product's own settings page (Joomla's profile editor), and tries the account's own tabs first: the password change, email change, and session tests reach Nextcloud, WordPress, and Joomla.
* After signing in again, forms carry the new session's anti-forgery token: a site that signs out on a wrong token (OpenProject, Redmine) no longer drops the scan's session for good.
* Password reset links are used before the requests that spend a site's limit on reset emails, and a reset check that couldn't compare links says so.
* Default credentials: BookStack's default administrator; the sign-in page the scan signed in on is tried, signed out, even when the crawl never saw its form.
* A lost session is noticed on sites that answer every page with their sign-in form, or with one message, rather than redirecting (Dolibarr, OpenEMR).

**Mutual TLS**

* Client certificates (`--client-cert`, PEM or PKCS#12, with `--client-key` and `--client-cert-password`), presented by every check and the headless browser. A new check, `tls.client-cert`, records whether a site asks for or requires one, and reports a site that accepts any certificate.

**Safer, more reliable scanning**

* `--max-records` also limits the successful calls of each write operation of MCP tools, gRPC methods, and JSON-RPC methods.
* A limit on a single form (such as WordPress's comment flood limit) no longer slows the whole scan.
* A stalled headless browser no longer hangs a scan: each command times out after 30 seconds.
* SSRF testing stops sending cloud metadata addresses through an input once one times out, so a slow page doesn't hold up the rest of the scan.
* `auth.password-returned` no longer reports the word "password" in prose.
* A form that edits a record (a profile, the account's settings) is put back after each payload, and the choices in it (language, time zone) aren't injected: a payload stored there could break every page the account sees.
* `--max-records` counts creates that lead back to a list, to a page with no ID, or to a record named in the URL's fragment (Redmine's news and categories, WordPress's comments).
* A refusal from one endpoint (Nextcloud's app images) no longer pauses the whole scan: the site's root page is asked first, and if it answers, only that endpoint waits.
* Forms that add keys, secrets, or CI variables under an account's or a project's settings (Gitea) are left alone unless `--destructive` is given.
* A limit on one route (BookStack's exports, each book's own URL) pauses that route, not the scan; the crawl and the injection checks put off its URLs and come back to them when it answers again, and a scan held back by a limit says so as it runs; another path refusing a request too no longer turns that route's limit into the whole site's, which slowed the scan for minutes
* A site's records (fifty books, each with the same forms) are injected through a few of each kind, not every one.
* Injection checks test the inputs that only read before those that write, and stored XSS and the upload checks run after them, so content a scan adds doesn't change a page another check is comparing.
* Single-page apps drawn from in-page Vue templates (Wiki.js) or behind a loading screen (Paperless-ngx) are rendered; drf-spectacular's `/api/schema/` is read.

**Fewer false positives**

* `auth.totp.disable-without-reauth` no longer says a page asks for the password when it only offers to set an app up again (WordPress, Joomla).
* `auth.totp.no-lockout` recognizes a limit that is a growing delay (WordPress's Two Factor plugin): when the right code signs in after thirty wrong ones, it enters more, and the right one again while a delay would still run.
* `inject.ldap` confirms a condition six more times, in random order: a page that shows what another check last sent it could answer the first ones by chance.
* `auth.activation.reusable` needs the link to work a third time: on a slow site, the second use could be the first to go through.
* Access control: links that differ only in paging or sorting, links the reader's own pages show, and members' public profiles.
* Injection: a redirect to the URL given (SSRF); values echoed twice encoded, or escaped as Rails escapes them; page lists of the scan's own records, relative times, and counts (second-order SQL injection, which also confirms a third time); stored text whose quotes a page makes curly, and email addresses scrambled differently at each load (WordPress), which also hid real second-order SQL injection.
* Sessions and cookies: a pass-through page after signing in; CSRF cookies taken for sessions; short marker cookies.
* Content: password policy settings and post passwords taken for passwords shown; example values and SVG path data taken for internal addresses; placeholders taken for detailed errors; Laravel's long redirect URLs taken for pages; scripts taken for personal pages; GET forms with an anti-forgery token taken for forgeable state changes.
* Password changes: an administrator's add-user and edit-user forms.
* Access control: a link that carries its owner's key in the query (Redmine's feeds) signs anyone in, and isn't an IDOR.
* A page whose anti-forgery token was renewed (Gitea, every few minutes) is still the signed-in page: the session tests no longer skip a live session.
* Forbidden bypasses: the site's root page, changed meanwhile by the scan's own activity (BookStack's), isn't the refused page served through a header.
* Password reset notices that name the account ("Password for alice changed on Nextcloud") are recognized.

## 0.16.0 - 2026-12-16

This release adds a large number of new checks, makes signed-in scans work
with nearly any sign-in, frames reports by compliance standards, and makes
scans safer to run against real applications. It also adds an HTML report
and SSH scanning.
* Password rules (`auth.password-policy`): a page that loses some of the keys typed into its password field is no longer reported as limiting the password's length.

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

* A safety filter, at every level, holds back requests that look destructive: deleting or archiving records, signing out, changing passwords, email addresses, or settings, paying, sending invitations, installing plugins, and the like. `--max-records` limits how many records a scan creates through any one endpoint.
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
