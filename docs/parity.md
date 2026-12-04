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

Last reviewed: 2026-12-04.

## Summary

| Area | ✅ | 🟡 | ❌ | ➖ |
|---|---:|---:|---:|---:|
| Injection and active testing | 8 | 0 | 2 | 0 |
| Response headers | 20 | 0 | 1 | 2 |
| Cookies | 7 | 0 | 0 | 0 |
| Response content | 7 | 0 | 0 | 0 |
| Files and paths | 16 | 2 | 0 | 0 |
| Server and application specific | 25 | 0 | 0 | 0 |
| TLS | 0 | 0 | 8 groups (~45 issues) | 1 |
| DNS and network | 4 | 0 | 1 | 0 |
| Scanner capabilities | 5 | 0 | 2 | 0 |

yawast2 is ahead on everything it implements: injection detection is
substantially stronger, and the passive checks are tuned to reduce
yawast-ng's noise (see the notes below). The remaining gap is mainly **TLS**.

## Injection and active testing

| yawast-ng check | yawast2 | Status | Notes |
|---|---|---|---|
| SQL injection, error-based (MySQL, MSSQL, PostgreSQL, Oracle) | `inject.sqli` (error-based) | ✅ | Better: adds MariaDB, SQLite, and generic driver errors; only reports errors absent from the baseline; *certain* when the balanced form (`''`) is clean. yawast-ng's generic patterns ("syntax error", "database error") match ordinary page text. |
| Blind SQL injection, time-based | `inject.sqli` (time-based) | ✅ | Better: yawast-ng sends one `OR SLEEP(3)` request and reports if the response took 2.5s. That is unconfirmed, and `OR` can affect every row in an `UPDATE`/`DELETE`. yawast2 uses `AND` only, an escalating delay with controls, and skips slow baselines. Gap: no Oracle time payload (yawast-ng's `WAIT 3` is not valid Oracle syntax either); `DBMS_PIPE.RECEIVE_MESSAGE` would add it (**S**). |
| *(not in yawast-ng)* | `inject.sqli` (boolean-based) | ✅ | New in yawast2. |
| Reflected XSS | `inject.xss` | ✅ | Better: yawast-ng checks whether a fixed payload string appears in the response. yawast2 classifies 8 contexts and confirms by parsing the response for the injected element or attribute. |
| DOM-based XSS | none | ❌ | yawast-ng's version is a heuristic search for source and sink patterns in page JavaScript, with no data flow, so it reports any page that uses both. A real implementation needs JS analysis or a headless browser that observes sinks. **L**; a heuristic port is **S** but of little value. |
| Command injection | `inject.cmdi` | ✅ | Better: yawast-ng looks for `id`, `/etc/passwd`, or `win.ini` output from fixed payloads. yawast2's split-marker echo cannot be faked by reflection, covers `$()`/backticks/quote breakouts, and adds blind (time-based) detection. |
| Open redirect | none | ❌ | Redirect parameters (`url`, `next`, `return`, ...) and form fields; confirm by the `Location` header or meta/JS redirect pointing at a marker host. **M** |
| User enumeration via password-reset responses | `auth.user-enum` (response) | ✅ | Better: yawast-ng needs `--pass_reset_page` and Selenium, and prompts interactively for a valid username. yawast2 finds reset *and login* forms by crawling and tries configured and common usernames. |
| User enumeration via password-reset timing | `auth.user-enum` (timing) | ✅ | Better: interleaved samples with strict separation, on login and reset forms. |
| *(not in yawast-ng)* | `auth.user-enum` on login forms | ✅ | New in yawast2. |

## Response headers

| yawast-ng check | yawast2 | Status | Notes / effort |
|---|---|---|---|
| X-Powered-By present | `http.headers` | ✅ | Checked on every collected page; each value reported once. |
| HSTS header not sent | `http.headers` | ✅ | |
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
| Content-Security-Policy missing | `http.headers` | ✅ | Parity for missing. Evaluating weak policies (`unsafe-inline`, wildcards) would go further. **M** |
| Referrer-Policy missing | `http.headers` | ✅ | |
| Permissions-Policy missing | `http.headers` | ✅ | Accepts the older Feature-Policy header. |
| X-XSS-Protection present (deprecated) | `http.headers` | ✅ | Better: `X-XSS-Protection: 0`, the recommended value, is not reported. |
| Public-Key-Pins missing | none | ➖ | HPKP was removed from browsers; recommending it would be wrong. |
| HSTS preload status (Chromium list) | none | ❌ | Needs the Chromium preload list (fetched or embedded). **M** |
| Duplicate headers | `http.response` | ✅ | Better: only headers that must be unique, and only when the copies conflict. yawast-ng reported any repeated header, such as `Cache-Control`, that legitimately repeats. |
| CORS `Access-Control-Allow-Origin: *` | `http.cors` | ✅ | Better: also sends a random foreign `Origin` and `null` to every page, and reports reflection when credentials are allowed (high severity). |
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

## Files and paths

| yawast-ng check | yawast2 | Status | Notes / effort |
|---|---|---|---|
| phpinfo() pages | `discovery.files` | 🟡 | Now probes `version.php` and `x.php` too. Still missing: checking crawled links named like phpinfo. **S** |
| Git metadata | `discovery.files` | ✅ | Content-confirmed `/.git/config` and `/.git/HEAD`. |
| Subversion metadata | `discovery.files` | ✅ | `/.svn/entries`, `/.svn/wc.db`. |
| Mercurial, Bazaar, CVS metadata | `discovery.files` | ✅ | |
| Apache `/server-status`, `/server-info` | `discovery.files` | ✅ | |
| .env files | `discovery.files` | ✅ | Not in yawast-ng. |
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
| Directory listing enabled | `http.directory-listing` | ✅ | Not in yawast-ng as a check: it only reported directories that answered. Recognizes listings from Apache, nginx, lighttpd, IIS, Tomcat, Jetty, Python, Node serve-index, and Go by their generated markup, not by prose. Checks every collected page and wordlist hit, and requests up to 50 unfetched directories of crawled pages, shallowest first. |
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
| Tomcat Manager / Host Manager exposed | `discovery.files` | ✅ | Better: only a login prompt (401) or the console itself (200) is reported. A 403 (remote access refused, Tomcat's default) is not, though its page also mentions tomcat-users.xml. |
| Tomcat Manager weak password | `apps.tomcat.manager-password` (intrusive) | ✅ | Fixed: yawast-ng sent the credentials without the `Basic` scheme, and to the site root rather than the Manager, so it could not succeed. Tries default and documented example accounts on the Manager and Host Manager. Only consoles that identify as Tomcat are tried, never other Basic logins. At most four attempts per username, below the lockout threshold of Tomcat's default LockOutRealm. |
| Tomcat PUT RCE (CVE-2017-12615/12617) | `apps.tomcat.put` (intrusive) | ✅ | Fixed: yawast-ng's JSP printed an unquoted token, which fails to compile. Tomcat's compile-error page echoes the source, so its check passed whether or not code ran. The new JSP prints a random marker reversed, so only execution produces it. Tries the trailing-slash, trailing-space, and `::$DATA` variants in the root and up to four Tomcat app directories, only on sites showing Tomcat. The file is left as evidence, with a fixed name per directory so rescans overwrite it. |
| Tomcat Windows CGI RCE (CVE-2019-0232) | `apps.tomcat.cgi` | ✅ | Fixed: yawast-ng sent `?dir`, which passes `dir` to the script as an argument. The exploit needs `?&dir`, where `&` starts a second command. Sends `?&ver` (prints the Windows version) to batch scripts under cgi-bin: crawled ones plus common names in each Tomcat app directory, only on sites showing Tomcat. Confirmed against the script's normal output. |
| Struts sample files | `discovery.files` | ✅ | yawast-ng's six sample paths, confirmed by content. The requested path is ignored when matching, so a not-found page that echoes it does not count. |
| PHP-FPM RCE (CVE-2019-11043) | `apps.php-fpm` (opt-in, intrusive) | ✅ | Only the public PoC's detection step (phuip-fpizdam), never its exploit step: a newline in PATH_INFO, with query strings of 1500 to 1950 bytes, crashes a vulnerable worker, so nginx returns 502. A hit must repeat, and the same request without the newline must not fail, which rules out an overloaded server. Opt-in, as yawast-ng's `--php_page` was, because detection crashes workers. Runs only on nginx + PHP sites, on up to three PHP pages. The affected PHP lines are end of life, so `software.versions` reports them anyway. |
| Rails file disclosure (CVE-2019-5418) | `apps.rails` | ✅ | Probes up to five HTML pages that Rails served (X-Runtime, Rails session cookie, CSRF meta tag), rather than only URLs ending in "/". Pages that already contain a passwd line are skipped. |
| WordPress version detection / outdated | `software.versions` | ✅ | From the generator meta tag, the feed generator, and readme.html. |
| WordPress user enumeration via wp-json | `apps.wordpress` | ✅ | Finds the WordPress base, including installs in a subdirectory, from wp-content and wp-includes links. Tries `/wp-json/wp/v2/users`, then `?rest_route=`. Reported as one finding listing the users. |
| WordPress plugin local path disclosure | `apps.wordpress` | ✅ | yawast-ng's list of plugin files that fail when requested directly. |
| Jira detected / version | `discovery.files` | ✅ | `/secure/Dashboard.jspa` and `/jira/secure/Dashboard.jspa`; version and build in evidence data. |
| Jira open user registration | `discovery.files` | ✅ | |
| WAF detection (Cloudflare, Incapsula) | `http.waf` | ✅ | Better: also Akamai, Sucuri, F5 BIG-IP ASM, Barracuda, FortiWeb, ModSecurity, and the CloudFront, Azure Front Door, and Fastly CDNs. Passive: uses headers and cookies only. Recorded as `technology` observations (category `waf`, `cdn`, or `waf/cdn`), not findings. |
| HTTP methods: PROPFIND, TRACE, OPTIONS enumeration | `http.methods` | ✅ | Better: TRACE is confirmed by a marker header echoed back, and WebDAV by a 207 Multi-Status response. |

## TLS

yawast-ng uses the SSL Labs API by default and falls back to SSLyze for targets
SSL Labs cannot reach. yawast2 has no TLS checks yet. The architecture plans a
pure-Go implementation: raw ClientHello probing for protocol and cipher
enumeration (Go's `crypto/tls` cannot negotiate legacy protocols), and
`crypto/x509` for certificates. Parity should target **SSLyze-level**
coverage. Several issues (GOLDENDOODLE, Zombie/Sleeping POODLE, the OpenSSL
padding-oracle CVEs) are only reported via SSL Labs, so they are listed
separately.

| yawast-ng issues | Status | Notes / effort |
|---|---|---|
| **Certificate**: expired, not yet valid, self-signed, untrusted chain, hostname mismatch, bad common name, insecure key, insecure signature (MD5/SHA-1), revoked, Symantec root, blacklisted | ❌ | `crypto/x509` makes most of this **M**. Revocation (OCSP/CRL) is a further **M**. |
| **Protocols**: SSLv2/SSLv3 enabled, TLS 1.0 enabled, TLS 1.3 not enabled, TLS 1.3 early data (0-RTT) | ❌ | Raw ClientHello prober. **L**, the foundation for the rows below. |
| **Cipher suites**: RC4, CBC, weak (<128-bit), export (FREAK), no AEAD, limited forward secrecy | ❌ | Prober + cipher database. **M** |
| **Key exchange**: LOGJAM / weak DH, known DH primes, DH and ECDH parameter reuse | ❌ | **M** |
| **Protocol features**: compression (CRIME), insecure renegotiation, fallback SCSV missing, OCSP stapling missing, session resumption, heartbeat extension | ❌ | **M** |
| **Implementation vulnerabilities**: Heartbleed, OpenSSL CCS injection (CVE-2014-0224), ROBOT, Ticketbleed, POODLE (SSLv3 and TLS), DROWN | ❌ | **L**: each needs a purpose-built probe. |
| **SWEET32**: yawast-ng's real test (many requests over one 3DES session), not just a 64-bit cipher check | ❌ | **M**: port the original approach. |
| **SSL Labs-only**: GOLDENDOODLE, Zombie POODLE, Sleeping POODLE, OpenSSL CVE-2016-2107 and CVE-2019-1559 | ❌ | Padding-oracle probes. **L**, or an optional SSL Labs integration. |
| SSL Labs API integration | ➖ | A third-party, rate-limited, public-hosts-only service is a poor fit for CI. Consider it as an optional extra once native checks exist. |

## DNS and network

| yawast-ng check | yawast2 | Status | Notes / effort |
|---|---|---|---|
| CAA records missing (with CNAME chasing) | `dns.caa` | ✅ | Follows RFC 8659: climbs from the host name toward the TLD to the first name with CAA records, and the resolver follows CNAMEs. yawast-ng also climbed the CNAME target's parents, as an older erratum required. The records found are an observation. When no resolver answers, the check notes it instead of reporting CAA as missing. |
| DNSSEC not enabled | `dns.dnssec` | ✅ | DNSKEY at the registrable domain (public suffix list), with the keys (KSK/ZSK, algorithm) as an observation. |
| Informational: A/AAAA + PTR, TXT, MX, NS, SRV, IP owner (ASN) | `dns.records`, `dns.srv` (opt-in) | ✅ | Recorded as observations. Addresses get reverse DNS and their network owner. MX, NS and SRV targets get their address and owner, and null MX is recognized. Owners come from iptoasn.com data (public domain), embedded and refreshed weekly like the other datasets, so scans never download it. The weekly job rewrites the 11 MB upstream file into a 3 MB lookup format (no unrouted ranges, merged ranges, names stored once) that is exact for every IPv4 and IPv6 range. `--asn-data` takes another copy. The SRV list is yawast-ng's 775 names plus about 45 common services it lacked (SIP, XMPP, LDAP, Kerberos, autodiscover). |
| Subdomain enumeration (2,354 names, `--subdomains`) | `dns.subdomains` (opt-in) | ✅ | Same list. Better: wildcard domains are detected with random labels, and names that resolve only to the wildcard's addresses are ignored. |
| Open ports (`--ports`) | none | ❌ | Deferred. **M**, opt-in and intrusive. Arguably out of scope for a web scanner (nmap does it better). |

## Scanner capabilities

Not checks, but features yawast-ng has that affect what can be detected.

| yawast-ng capability | yawast2 | Status | Notes |
|---|---|---|---|
| Crawling / spidering | `discovery.crawl` | ✅ | `--max-pages`, default 1,000. yawast-ng's limit is `max_spider_pages` in `~/.yawast-ng.json`, default 10,000. yawast2's default is lower because every distinct parameter found is tested by the injection checks. Breadth-first to depth 5, 8 fetches at a time, with results independent of response timing. Same-origin, collects forms and parameters, and avoids logout links. Seeded from robots.txt and sitemaps. At most 10 query-string variants of one path are fetched (calendars, paging), though every variant's parameters are tested. When the budget is reached, the report says so (`checks[].notes`). |
| Proxy (`--proxy`, e.g. Burp) | `--proxy` | ✅ | http, https, and socks5 proxies, with credentials in the URL. All scan traffic uses it, including hand-built requests (tunneled with CONNECT or SOCKS5 so they are not rewritten); a lint rule stops checks from opening their own connections. |
| Session cookie / headers | `--cookie`, `--header` | ✅ | |
| JSON output | `json`, `jsonl`, `sarif`, `text` | ✅ | Better: versioned schema, stable rule IDs, fingerprints, SARIF, exit codes. |
| Authenticated scanning by logging in (`--user`/`--password`, login form detection) | none | ❌ | **M**: a recon-phase login that injects the session into the client; must keep the crawler away from logout. |
| Informational data in reports (methods, HSTS preload, DNS records, technologies) | report `observations` (schema 1.3.0) | ✅ | Observations hold facts that are not problems. They are kept apart from findings, so they never affect `--fail-on`, SARIF, or fingerprints. Kinds so far: `technology` (every detected product and version, with its current/outdated/unsupported status, plus JavaScript libraries, WAFs and CDNs, Rails, and Telerik), `http.methods`, `hsts` (the site's policy; yawast-ng's HSTS preload-list lookup sent the domain to a third-party service and is not done), `third-party.scripts`, `crawl` (coverage), `injection.points`, `robots.txt`, and `sitemap`. Checks declare the kinds they record, as with rules. They appear in JSON, as JSONL events, and as a text summary. DNS records will use the same mechanism. |
| Plugin system (Python entry points) | none | ❌ | Replaced by design with declarative YAML checks plus compiled checks. Generalizing `files.yaml` into request/match definitions would cover most plugin use cases. **M** |

## Suggested order

1. ~~**Quick wins (mostly S):** disclosure headers, security headers, cookie
   variants, HTTP methods, content checks (insecure links, internal IPs, SRI),
   and known-path YAML entries.~~ Done, apart from crawled phpinfo links,
   which need discovery that runs after crawling.
2. ~~**Observations in the report schema**, before checks that are mainly
   informational (DNS, technologies, WAF, sitemap).~~ Done (schema 1.3.0).
3. ~~**Product identification and the version data pipeline**~~ Done,
   including vulnerable JavaScript libraries (Retire.js).
4. **TLS**: certificate checks first (fast value), then the ClientHello prober
   and protocol/cipher enumeration, then individual vulnerability probes.
5. **Application-specific checks** (Tomcat, ASP.NET, WordPress, Jira, Rails,
   PHP) and wordlist discovery.
6. **Open redirect, DOM XSS, and authenticated scanning.**

As each area lands, add matching xenon scenarios (and safe twins) so the
integration suite proves detection, and update this file.
