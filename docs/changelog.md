---
layout: doc
title: Changelog
permalink: /changelog/
description: What changed in each version of yawast.
---

<!-- Generated from CHANGELOG.md by scripts/update-site-data.sh; edit that instead. -->

## 0.16.0 - In Development

This release adds many new checks, makes scans safer to run against real
applications, and cuts false positives. It also adds an HTML report.

**Smarter check selection**

* Checks for vulnerabilities in particular releases (Apache httpd, Tomcat, PHP-FPM, WordPress wp2shell, Spring4Shell's Tomcat path) are skipped when the site shows a version outside them, and the report says which version and where it was seen. A version counts only when every response that shows it agrees, when it is precise enough, and, for WordPress, when the site has one install. `--stack off`, or naming the check, runs it anyway.
* The Tomcat CGI check needs Windows, and Tomcat's version probes need Java: identified Unix and non-Java sites skip them.
* The `stack` observation lists the product versions the site showed.
* `recon.proxy` finds a reverse proxy in front of the site, and which servers the tiers are: it compares what rejects an over-long request (the front end) with what answers a missing page (the origin), and reads the headers a proxy adds from TRACE's echo. Behind a proxy, a server rules others out only when both tiers are known, and a server's version counts only for its own tier: an nginx `Server` header no longer rules out Apache checks when Apache is behind it.
* More of the stack is recognized: the default error pages of nginx, Apache httpd, IIS, Tomcat, LiteSpeed, ASP.NET, Express, Spring Boot, Werkzeug, Django, and Rails, and proxies and gateways (Envoy, AWS ALB, Azure Application Gateway, Google Cloud, Squid, Apache Traffic Server, Kong, HAProxy, Varnish, any `Via`).
* Checks that spend many requests testing for one product run only where something shows it: the Apache httpd CVE checks, nginx's alias check, PHP-FPM, Tomcat's RewriteValve, Spring4Shell, and the expression language and Apache Shiro probes. The ReDoS probes for python-multipart, Rails, and Express are skipped where the stack rules their language out.
* ETag formats identify the server that produced a file, often the origin behind a proxy (Apache httpd, nginx, Tomcat, Express, IIS); Jenkins, Kibana, Jira, Confluence, Magento, Shopify, and Nuxt are recognized; Jenkins (LTS and weekly), Kibana, Jira, and Confluence versions are checked for being outdated or unsupported.
* Links and form actions show the site's languages too (a form that posts to `login.php` shows PHP), whether or not the scan fetched them.

**Safer scanning**

* A form with a destructive button beside a harmless one (DVWA's Clear Guestbook beside Sign Guestbook) is tested with the harmless one, alone, as a browser sends only the button pressed.
* Forms that turn on two-factor sign-in, add SSH or GPG keys, create API tokens, add email addresses, create or edit users, or set configuration are held for every check.
* A request with a new password and its confirmation (two password fields, outside a registration) is held as a password change whatever its method. DVWA changes the password with a GET. The password rule check now holds a form's submission in the browser even when it's a GET, and stored cross-site scripting doesn't seed queries or API bodies with a password field. Before, a signed-in scan of DVWA changed the account's password and was signed out.

* A safety filter, at every level, holds back requests that look like they would do real harm: deleting data, signing out, changing a password or email address, paying, sending invitations, or reconfiguring the server. Such links aren't followed, and such forms and API operations aren't submitted. Each one held is listed in a note. `--destructive` turns the filter off, for disposable test systems.
* `--level dangerous`, above `intrusive`, is for checks that confirm a flaw by triggering it, which could destabilize a service. Use it only on test systems. yawast prints a warning when it's used, and the report records the level. `http.desync.confirm` uses it.
* The scan follows only redirects to HTTPS and between `www` and the bare domain. A redirect to another host on the same domain (an identity provider, for example) is noted, not followed.
* A target with a path is scanned as that application: the crawl and file discovery stay under its directory.
* Password guessing (Tomcat Manager) and user enumeration stay below common lockout limits, and password reset forms are tried only with accounts you give, so no one else gets a reset email.
* MySQL time-based SQL injection no longer sleeps once per row, which could stall a query for minutes.
* A Kimai audit (two team leads; CVE-2026-28685) found more the scan shouldn't do. Now held: a link that sets a record's status (`/invoice/change-status/4/canceled/<token>`, which cancelled an invoice), and a field that forces a new password or switches the account off (Kimai's profile form's `requiresPasswordReset`, which a payload turned on and locked the scan out). Password change forms with Symfony's nested names (`user_password[plainPassword][first]`) are held, where every injection check had posted to one. Each new value in a tags, labels, or categories field counts toward the creation budget (350 tags had been made by forms Kimai refused).
* A second Gitea audit, signed in as its administrator with a second account, found what the injection checks did to another user's repository, which the administrator may edit. Now held at every level: forms that commit to a code repository, tag it, or branch it (a commit message, a tag's or a new branch's name; the push often starts CI). Before, 28 commits of payloads left the README gone. The creation budget also counts records a form makes when it leads back to a list (Gitea's new label) or to a page by name (a wiki page by its title). Before, 80 labels and 60 wiki pages were made where 25 was the cap.
* API documents in a documentation page's script (Stoplight Elements, as Kimai's `/api/doc` has it) are read.
* CSRF validation isn't reported for a form whose real token's submission is refused too (the form again, with its fields' errors). Symfony checks the token with the fields, and Kimai's templates show only the fields' errors, so any token got the same answer.
* Boolean SQL and NoSQL injection learn what a page varies by itself from three loads of it, not two. Two loads of xenon's store item page sometimes showed the same viewer count ("61 people are viewing this now", one chance in 59), so the count looked fixed, and the next load looked like a changed page. The injection was missed in about 1 scan in 35, 0 in 200 now.
* Boolean SQL and NoSQL injection, and NoSQL injection's `$ne`/`$eq` test, confirm with a third round, and the boolean tests use numbers no date parser reads as a time or a year (PHP read `2026-12-01 && 2287==2316` as a later time). A page that answers at random from a few (xenon's search) had lined up by chance twice in CI.
* A session that outlives signing out names the cookie that does (Kimai's remember-me cookie, which signing out doesn't revoke).
* User enumeration no longer takes a settings form for a sign-in form: Gitea's settings forms carry decoy username and password fields (`_autofill_dummy_*`) to keep browsers from filling in the real ones, and it had been submitted 52 times. Forms the safety filter holds aren't submitted as sign-ins either.
* Second-order SQL injection treats a form whose path creates (`/repo/create`, `.../new`) as making a record each time, whatever defaults it shows, and so never switches it back and forth.
* SQL injection payloads that end the statement early (a comment, `--` or `#`, or a second statement after `;`) go only to requests that shouldn't change anything (GET). In a form that updates a record, a comment after the value drops the rest of the statement, its `WHERE` among it, and every row would be updated.
* The crawler skips installers, disk images, and archives.

**New checks**

* `yawast ssh <host[:port]>`: an SSH server, without signing in. It reports:
  * the software and version, and that version's known vulnerabilities: OpenSSH regreSSHion (CVE-2024-6387), the 9.1p1 double free (CVE-2023-25136), the ping exhaustion (CVE-2025-26466), user enumeration (CVE-2018-15473); libssh's authentication bypass (CVE-2018-10933); Erlang/OTP's pre-authentication code execution (CVE-2025-32433); old Dropbear. Distribution builds are compared with their known fixed revisions, or are tentative;
  * outdated OpenSSH and Dropbear (`software.outdated`; the current-version data now has both);
  * the algorithms in its offer: weak key exchange, ciphers, and MACs, SHA-1 host key signatures, no post-quantum key exchange, and Terrapin (CVE-2023-48795);
  * its host keys: fingerprints, RSA under 2048 bits, DSA, ROCA, and Debian's weak keys;
  * the sign-in methods it offers, learned without sending a credential: password sign-in, and sign-in without any;
  * SSHFP records: missing, not matching, or unsigned;
  * SSH protocol 1;
  * CVE-2026-123158 ("sshole", OpenSSH before 10.6p2 on musl without PAM). By version and password sign-in it's tentative. With `--level dangerous`, `ssh.sshole` signs in to `alpine` and `root` with a 300-byte random password after a wrong one: a sign-in is certain, and the connection is closed at once. It waits out OpenSSH's per-source penalties, which drop a scanner's connections after failed or invalid-user sign-ins. Validated on OpenSSH 10.6p1 built on Alpine (found, certain) and 10.6p2 (refused).

  Validated in `test/labs/ssh`. OpenSSH 9.3p1 built from source with an old-client configuration showed regreSSHion, Terrapin, the weak algorithms, and its 1024-bit key. Debian 12's and Ubuntu 22.04's packages were recognized as fixed for regreSSHion. An Erlang/OTP 27.3.2 daemon showed CVE-2025-32433. Current Alpine OpenSSH and Dropbear were checked too. See [SSH servers](https://yawast.com/ssh/).
* Compliance framing (`--compliance pci-dss`), starting with PCI DSS v4.0.1. The report gains a section listing each requirement yawast knows about: a potential violation (its findings, linked), tested without findings, not tested, or not testable by yawast. Rules carry their requirements in JSON (`compliance`, schema 1.7.0) and as SARIF tags (`pci-dss:4.2.1`). The mapping is a scheme file in the rule catalog (`catalog/compliance/pci-dss.yaml`), checked at load so a renamed rule can't silently drop out. More schemes can follow the same way. See [Compliance](https://yawast.com/compliance/). New checks for it:
  * payment pages (`http.payment`): pages with card fields or a provider's embedded form. It reports other sites' scripts without integrity checks (6.4.3; the providers' own aside), no Content-Security-Policy restricting scripts (11.6.1), and the page or its card form over HTTP (4.2.1), and lists each page's scripts in a `payment.scripts` observation. Validated on pages modeled on Bootstrap's checkout, Stripe Elements, and Braintree Hosted Fields (`test/labs/payment-pages`);
  * account lockout (`auth.lockout`, intrusive): with an account the scan registered, never one it was given, 11 wrong passwords and then the right one (8.3.4). It runs after every other check that signs in. On the register lab, Gitea, Redmine, WordPress, Joomla, and Keycloak (by default) had no lockout; BookStack's throttling and Keycloak with brute-force detection on were noted as locking;
  * passwords under 12 characters (`auth.password-policy.pci-min-length`, 8.3.6), from the measurement the password policy check already makes;
  * card security codes in URLs (`http.content.card-security-code`, 3.3.1);
  * exposed services (`network.ports`, opt-in): telnet, FTP, rlogin, and rsh (2.2.7), RDP and VNC, and databases (1.4.2). What the service sends first (FTP's greeting, telnet's negotiation, VNC's and MySQL's handshakes) confirms it, sending nothing. The port list now always includes the database ports nmap's list lacks (Redis, MongoDB, CouchDB, Cassandra, Memcached). Validated on vsftpd, busybox telnetd, x11vnc, MySQL, PostgreSQL, Redis, and MongoDB (`test/labs/exposed-services`).
* Out-of-band testing, through an [interactsh](https://github.com/projectdiscovery/interactsh) server, for flaws that show nothing in the response. It's off unless `--oob` names a server: `public` for ProjectDiscovery's, or your own interactsh-server's URL (with `--oob-token`, and `--oob-domain` when the API is reached by another name). Each payload has a host of its own, so a hit names its input however late it comes. yawast waits `--oob-wait` after the last check, and the report's `stats.oob` counts the payloads and the hits. A connection (HTTP, LDAP) is certain; a lookup alone is firm.
  * Blind server-side request forgery (`inject.ssrf`) in inputs that hold a URL or a host.
  * Blind command injection (`inject.cmdi`): `nslookup` after each common separator, in POSIX shells and cmd.exe.
  * Blind XXE (`inject.xxe`): a general entity and an external DTD naming the host.
  * SQL injection out of band (`inject.sqli`): a name lookup from inside the statement (Oracle's UTL_INADDR and XMLType, PostgreSQL's dblink, SQL Server's extended-events reader and xp_dirtree, MySQL's LOAD_FILE on Windows), in expressions that leave the statement whole. It finds injection that shows nothing and can't be timed, such as a query a queue's worker runs later.
  * Log4Shell (`apps.log4shell`, CVE-2021-44228) in the headers applications log, and in inputs where the stack shows Java. The LDAP request gets an empty answer, so no class is ever loaded.
* Server-side injection:
  * LDAP injection (`inject.ldap`), including sign-in forms, confirmed by filter syntax only LDAP understands. When signed in, `auth.ldap-login` checks the sign-in itself.
  * Second-order SQL injection (`inject.sqli.second-order`, intrusive): a value stored safely, then put in SQL unsafely by another page. Each input that stores is sent text with quotes and a marker after each one, and the site's pages are fetched again. A database error that quotes a marker names both the input and the page that uses its value. Forms that edit a record are switched between the quotes and the quotes doubled (valid SQL either way), twice, which confirms a page that changes even when it shows no error, and the fields are put back. Pages that started failing after a comment-style form (one that only creates records) are listed as leads. At `--level dangerous`, with `--oob`, it also stores SQL that makes the database look up an out-of-band host, through every form, and leaves it there. A use the scan never sees, such as a nightly job, an admin's report, or a mailing, is then reported when its lookup arrives, naming the field and the database. It runs before the other active checks, which store their own payloads. Validated on MySQL, MariaDB, PostgreSQL, SQL Server, Oracle, and SQLite (`test/labs/sqli`).
  * NoSQL injection (MongoDB) (`inject.nosqli`): query operators, login bypass, and `$where` JavaScript.
  * Expression language injection (`inject.el`): SpEL, OGNL, Jakarta EL, MVEL, and JEXL.
  * Stored cross-site scripting (`inject.xss.stored`, intrusive): every field of every form, query, and JSON body is sent a character probe once, then the site's pages are fetched again to find where each is shown, and what its filtering lets through there; it's confirmed by the probe itself where it can be, and otherwise by markup that does nothing and leaves the page working. It follows a preview's confirmation step and the pages new items get, and reports who sees it (anyone, or signed-in users). Sign-in, registration, password, and fetching forms (a webhook's URL) aren't submitted, nor fields that name things (usernames, ids). What it submits is listed for removal. Validated on WackoPicko, DVWA, Gogs (CVE-2022-31038), and MantisBT (CVE-2018-14504).
  * Server-side include and edge side include injection (`inject.ssi`): input that a server (Apache httpd, nginx) parses for SSI directives, or a cache (Varnish, CDNs) for ESI tags, proved with directives that do nothing outside the response (SSI's set and echo of a variable, ESI's remove). exec and include are never sent.
  * Code injection (`inject.code`): input that reaches eval in PHP, Node.js, Python, Ruby, or Perl, as the whole expression or inside a string literal. Each language is named by an expression only it computes (reversing a random string), by its eval parse errors, or, when nothing is shown, by constructs only it parses; at `--level intrusive`, by a sleep (except Node.js, whose only sleep stops the whole server). Validated on the real interpreters.
  * XPath injection, XInclude, XSLT, and XML injection (`inject.xpath`, `inject.xinclude`, `inject.xslt`, `inject.xml`). XXE is also found when the document isn't shown, through parser errors.
  * Insecure deserialization (`inject.deserialization`) in cookies, parameters, and bodies: Java, .NET, Python pickle, PHP, Ruby, Node.js, typed JSON (Jackson, Json.NET, fastjson), YAML, and XStream. Apache Shiro's rememberMe is tested with 40 published keys. Each flaw is confirmed harmlessly.
  * ASP.NET ViewState without a MAC, and unencrypted JSF state (`http.viewstate`, passive).
  * Regular expression denial of service (`inject.redos`, intrusive). It runs last, and keeps each response near a second.
* Client side:
  * Client-side template injection (`inject.csti`) in AngularJS and Vue, confirmed in the browser.
  * Client-side prototype pollution (`inject.prototype-pollution`), confirmed in the browser.
  * JSONP endpoints on the site (`http.jsonp`), found in the pages' and scripts' URLs and by trying a callback on JSON endpoints: one that writes back any callback runs any script, and a Content-Security-Policy that trusts `'self'` trusts it too (DVWA's CSP page, high level).
  * DOM checks cover more sinks (cookies, Web Storage, WebSocket URLs, `document.domain`), and web messages from any origin as a source.
  * CSS injection, link manipulation, and form action hijacking (`inject.xss`): input that HTML encoding doesn't stop, which controls a style attribute or element, an imported style sheet, a link, the URL a form submits to (high when the form has a password field), or the page's base URL (cross-site scripting when the page loads a script by a relative URL), and a script's URL. Validated on Jinja2, EJS, PHP, and Go's html/template.
  * `privacy.leaks` (browser): passwords, session tokens, and personal data that pages send to analytics, session replay, error reporting, and ad pixels. It names the vendor and the field. Your own credentials are never let out of the browser.
* Authentication and sessions:
  * `auth.password-policy` (browser): password rules NIST SP 800-63B-4 forbids or advises against, such as composition rules, short minimums, low maximums, blocked paste, and security questions. It tests registration and password change forms. At `--level intrusive`, registrations are also sent to the server, built so that no account is created.
  * Active JWT tests (`http.jwt.forgery`): a server that accepts a wrong signature, `alg: none`, an embedded key, or a `kid` path to `/dev/null`.
  * CSRF token validation (`http.csrf.validation`, intrusive): forms and header tokens the server accepts when altered or missing.
  * In signed-in scans: session fixation, and sessions that still work after signing out.
  * Accounts on more sites, from the register lab's Nextcloud, OpenProject, Paperless-ngx, and Flarum: an emailed code of mixed-case letters is read, and a sign-up's form after the code is filled; sign-up, sign-in, and reset forms in a dialog a button opens are reached; a site's link to its own page isn't taken for a sign-up link; a reset request a site answers slowly (it sends the email first) is given 90 seconds. An administrator's actions reach users whose list has no page per user (a row's menu, searched for through a search button, the row scrolled into view), and the user's own profile where it holds the administrator's controls; a menu item's button is pressed, not the item around it; a device wipe is never pressed. A user's page whose password field is a text input, Django-allauth's account pages, OpenProject's and Nextcloud's session pages, and a list of access tokens are recognized.
  * More of OWASP ASVS from what a scan already does:
    * Account security features (`auth.account-security`), from a signed-in crawl and the usual account pages (fetched signed in), each tentative: no list of the account's sessions (`auth.session.no-session-list`, V7.5.2), no second factor to set up (`auth.mfa.not-offered`, V6.3.3), and, on a site that is an OAuth authorization server, no page to revoke the applications a user authorized (`auth.oauth.no-grant-revocation`, V10.4.9).
    * Leaving the site without a warning (`http.redirect-exit-warning`, V3.7.3): the site's own links that lead off-site through it (`/out?url=...`), opened once each, sending the browser there at once (`http.redirect.no-exit-warning`).
    * Notices of changed credentials (V6.3.7), with an inbox: no email after a reset link set the password (`auth.password-reset.no-notification`), and none to the old address after the lifecycle account's address was changed on its settings page (`auth.email-change.no-notification`).
    * An administrator choosing a user's password (`auth.admin.sets-user-password`, V6.4.6), on the user's page `auth.admin-sessions` already opens.
    * A password reset that gets past two-factor authentication (`auth.totp.reset-bypass`, V6.4.3), with an inbox: `auth.totp` resets its account's password through the emailed link, and reports the reset page leaving the browser signed in without the code, or the new password alone signing in afterwards.
    * Short codes (`auth.mfa.weak-code`, V6.5.4): a code the site emailed to sign in, or the recovery codes kept when the authenticator app was set up, under 20 bits by length and characters (four digits, say; six count as enough).
    * The password kept in browser storage (`auth.session.password-in-storage`, V14.3.3): signed in, `localStorage` or `sessionStorage` holding the account's password, as it is, URL or Base64 encoded, or inside a stored object.
    * Changing the password (`auth.account-lifecycle`), on the account it registers: to a common breached password that fits its rules (`auth.password-change.common-accepted`, V6.2.4 and V6.2.12), then to a strong one, and another session still signed in afterwards with no offer to end it (`auth.password-change.sessions-kept`, V7.4.3). Checked on Gitea, BookStack, and Redmine (which ends other sessions).
    * Expired JSON Web Tokens (`http.jwt.expired-accepted`, V9.2.1) without a known secret: the site's own token, when its `exp` comes within four minutes, sent again two minutes after it, and reported when it gets the same response as before.
    * CSV (formula) injection (`inject.csv`, V1.2.10): where a CSV export the crawl found shows a value stored by `inject.xss.stored`, the field is given `=ywmarker`, and reported when the export writes it at the start of a cell, unescaped.
    * Ending sessions from the account's list (`auth.account-lifecycle`, V7.5.2): on its own account's list of sessions, the others are ended with each row's own control (never one that ends them all), and reported when a session from before is still signed in (`auth.session.end-ineffective`), or when none asked for the password again (`auth.session.end-without-reauth`). Checked on OpenProject.
    * Databases open to anyone (`network.service.no-auth`, V13.2.3), with `network.ports`: Redis answering PING, Memcached a command, Elasticsearch and CouchDB their APIs, without credentials; MySQL signing in root with an empty password; PostgreSQL signing in postgres with no password or `postgres`. Only the server's version or status is read.
    * Predictable anti-forgery tokens (`http.csrf.weak-token`, V11.5.1): a form's hidden CSRF token, read from twenty fresh visits, checked for a counter, the time, a hash of either, or under 64 bits.
    * Cookies other than the session's without a `__Host-` or `__Secure-` prefix (`http.cookies.prefix-missing-other`, info, V3.3.1 and V3.3.3): over HTTPS, with Secure, listed in one finding with the prefix each can take.
    * JSON injection (`inject.json`, V1.2.3): a parameter a JSON response repeats, sent with a value that closes its string and adds a member (`...","ywkey":"...`), coming back as a member of the document.
    * Cookies encrypted in ECB mode (`http.cookies.ecb`, V11.3.1): a value that decodes to whole 16-byte blocks with a random-looking block repeated.
    * Markdown and BBCode (`inject.xss.stored`, V1.3.5): where a stored value is shown as page text, one Markdown link and one BBCode link to a `javascript:` URL that names a marker, reported when the page draws either as a link.
  * Password reset: a reset form whose address is bound to the session that found it (Keycloak's) is reached again through the page that links to it; one a single-page app draws late (Mattermost) is waited for; and one a sign-in page shows in place ("Forgot your password?" as a button: Wiki.js) is opened by its control.
  * An administrator's actions on a user (`auth.admin-sessions`, intrusive, with `register:`, an inbox, and an account with `role: admin`): the scan registers an account for it, finds it in the site's administration (its user lists, searched), and as the administrator ends its sessions (`auth.admin.session-revoke-ineffective`, or `auth.admin.no-session-revoke` when there's no way to, OWASP ASVS V7.4.5), then disables it, or deletes it where it can't be disabled, and reports a session from before still signed in (`auth.session.kept-after-disable`, V7.4.2). Nothing is pressed on a page that isn't that user's own, and a control that ends everyone's sessions is never pressed. Validated on Gitea, Redmine, BookStack, WordPress, Joomla, Mattermost, and Wiki.js.
  * Signing in: a site that moves on by itself a moment after signing in (Wiki.js: "Login Successful! Redirecting...") is waited for, and no longer taken for a refused sign-in; a page asking where to open the site (Mattermost's "View in Browser") is passed. A session is judged by the usual account pages (`/profile`, `/p`, ...) when the site's other pages are the same to a visitor.
  * Account activation and deletion (`auth.account-lifecycle`, intrusive, with `register:` and an inbox): the scan registers one more account, for this check alone. It checks the activation links or codes the site emailed to every account it registered (`auth.activation.weak-token`), opens the link again (`auth.activation.reusable`, `auth.activation.login-reusable`), and judges a password the site made and emailed (`auth.initial-password.weak`, `auth.initial-password.reusable`) and the sign-up password emailed back (`auth.password.emailed`) (OWASP ASVS V6.4.1). Then it deletes the account from its own settings, confirming as asked ("type DELETE", the password, an emailed link), and reports another session still signed in afterwards (`auth.session.kept-after-delete`, V7.4.2). A sign-up by address alone whose email carries a password the site made now signs in with that password, not by magic link.
  * Password compared exactly (`auth.password-exact`, intrusive, OWASP ASVS V6.2.8): the scan's account signs in with its password's case swapped (`auth.password.case-insensitive`), or with a character added (`auth.password.truncated`). Two wrong passwords for the scan's own account, each sent once.
  * No password change found in a signed-in crawl (`auth.password-change.missing`, tentative, V6.2.2); a form on the account's settings that changes its email address without asking for the password (`auth.email-change.no-reauth`, tentative, V7.5.1); email as an authentication factor, alone (magic links) or as the second (an emailed code) (`auth.email-factor`, V6.3.6).
  * A sign-in with a password chosen to be wrong (the lockout check's, and the new exact-password check's) is sent once: it had been retried up to three times, as a refused sign-in with the right password is, so the lockout check's eleven wrong passwords were 33.
  * More of OWASP ASVS, passive or with a request or two:
    * `http.methods.arbitrary`: a made-up HTTP method answered as GET is (V4.1.4).
    * `http.graphql.no-depth-limit`: a GraphQL query nested 13 levels deep answered, where introspection is on (V4.3.1).
    * `http.cache.personal-served`: in signed-in scans, a page with the account's name served as a shared cache's hit (V14.2.2).
    * `http.cookies.session-long-lived` and `http.jwt.long-lived`: a session cookie, or a JWT, valid for over a month (V7.3.2). Remember-me cookies aren't counted.
    * `http.content.default-page`: a web or application server's default page (nginx, Apache httpd, IIS, Tomcat, and others) (V15.2.3).
  * Hostile uploads (`http.upload-abuse`, `--level dangerous` only, for test systems: each test writes to the server, and some are meant to exhaust it), through each upload form: a ZIP with `../` entries written above where it was extracted (`http.upload.zip-slip`, V5.3.3); a ZIP's symbolic link to `/etc/passwd` kept and followed (`http.upload.archive-symlink`, V5.2.5); a 256 KB ZIP extracted to its full 256 MiB of zeros (`http.upload.decompression-bomb`, V5.2.3); a 30,000x30,000-pixel PNG of under a megabyte stored (`http.upload.pixel-flood`, V5.2.6); a 64 MiB upload stored (`http.upload.size-unlimited`, V5.2.1). Every file holds only zeros and markers; the URLs of what was left on the server are noted.
  * DOM clobbering gadgets (`inject.dom.clobbering`, tentative, OWASP ASVS V3.2.3): static analysis finds a global read with a fallback (`window.config || {}`, `document.x ?? default`) reaching a sink (HTML, a script's `src`, a navigation), which an element with that id or name would supply. Known browser globals, and globals the script declares at its top level, don't count.
  * More of OWASP ASVS, mostly informational:
    * `http.headers.frame-ancestors.missing`: framing blocked by `X-Frame-Options` alone, without CSP `frame-ancestors` (V3.4.6).
    * `http.headers.coop.unsafe-none`: `Cross-Origin-Opener-Policy: unsafe-none` (V3.4.8).
    * `http.hsts.not-preloaded`: the opt-in preload check now reports a domain that isn't on the preload list (V3.7.4).
    * `http.csrf.get-state-change` (tentative): a form that looks state-changing sent with GET (V3.5.3).
    * `http.https.api-redirect`: API endpoints that redirect plain HTTP to HTTPS instead of refusing it (V4.1.2).
    * `http.content.secret-field`: API responses carrying password hashes, salts, MFA or client secrets, masked in the evidence (V15.3.1, V14.2.6).
    * `http.jwt.expired-accepted`: when a token's HMAC secret is a common one, a copy with `exp` an hour past, signed with it, is accepted (V9.2.1).
    * `auth.session.token-in-storage`: in signed-in scans, a session token or JWT kept in `localStorage` or `sessionStorage` (OWASP's HTML5 cheat sheet).
  * HTTP/2 request smuggling by Transfer-Encoding (`http.smuggling.h2`, technique H2.TE, `--level dangerous` only, for test systems): over HTTP/2, `transfer-encoding: chunked` with an unfinished chunked body is answered late three times while a complete one isn't (firm); then the start of a GET of a random path is left behind a finished chunked body, and a following GET of the target is answered with that path's response (certain). That leftover request can reach another visitor's request, hence the level.
  * Server-side prototype pollution (`inject.prototype-pollution-server`, `inject.prototype-pollution.server`, `--level dangerous` only, for test systems): each request with a JSON body (up to five) is sent with `"__proto__"` setting `exposedHeaders` to a header name of yawast's own and `"json spaces"` to 7. A page then naming the header in `Access-Control-Expose-Headers` (the cors middleware reads options it wasn't given from `Object.prototype`, on any Express) or JSON indented by seven spaces (Express up to 4.17) is certain. Both are set back after, and checked. Validated on lodash 4.17.4's `merge` (CVE-2018-3721) against 4.17.21, in `test/labs/prototype-pollution-server`, which the labs workflow runs. `json spaces`, PortSwigger's usual sign, no longer works from Express 4.18.
  * Sign-out controls inside menus: where a page shows no sign-out control, `auth.sessions` opens its likely menus one at a time and looks again in each. React and other frameworks add a menu's items only when it opens. Account menus are tried first (named account, profile, user, avatar), menus before dialogs, and at most eight. Each is opened with a real click, closed with Escape when it doesn't hold the control, and anything named like harm (delete, archive, leave) is never clicked. On Mattermost, "Log out" in the account menu was missed, so sign-out wasn't tested (and was reported as missing): it's now found, and the session and the site's WebSocket are both checked after it. A cookie that only identifies the user (Mattermost's `MMUSERID`) no longer counts as a session token when its value is found in storage, which had made `auth.session.token-in-storage` and `auth.session.storage-kept` report an analytics queue.
  * WebSockets, beyond cross-site hijacking, checked on `test/labs/websocket-auth` (in the labs workflow). The browser now records the text messages a socket sends and receives while a page runs.
    * `auth.websocket.fake-credential` and `auth.websocket.unauthenticated`: a socket the page opens with a credential of its own (a token in its URL, its subprotocol, or its first message) is opened again from the page's recorded messages, without cookies: with the credential, emptied, and made up. Refused when emptied and answered with a made-up one is certain. Answered when emptied is reported only where what it sends shows the scan's account.
    * `http.websocket.token-in-url`: a credential in a socket URL's query, masked. Socket URLs shown in any of `http.websocket`'s findings, observations, or notes now have their credentials masked. A cross-site hijacking finding used to show a page's token there.
    * `http.websocket.secret-field`: password hashes, salts, and MFA or signing secrets in what a socket's server sent, in the browser or to the check's own connections.
    * `auth.session.websocket-after-sign-out`: before signing out, `auth.sessions` records how the site's sockets answer the session (those that answer it otherwise than a visitor). After signing out, where the pages refuse the session, a socket answering it as before is reported. `http.websocket` hands its sockets to `auth.sessions` (`facts.WebSockets`), and socket conversations live in `internal/wsconv`, shared by both.
  * API access, from OpenAPI descriptions and the app's own API requests, checked on `test/labs/api-access` (a vulnerable API and a fixed one, in the labs workflow):
    * `auth.api-access` (safe; GET only): the operations a description says need credentials, and the requests the app's scripts made with a token or key, sent again with the scan's credentials, with none, and with a made-up token, key, or Basic pair. Refused without credentials and answered with a made-up one is `auth.api.fake-credential` (certain). Answered without credentials as with them is `auth.api.unauthenticated` where something says the data is private: the answer shows the scan's account, or most of the description's other credentialed operations refuse such callers (and the operation's name isn't public by nature, like status or licenses). Otherwise it's `http.api.spec-security-mismatch` (low): a description claiming credentials the API doesn't ask for, as Gitea's does on its license and template lists.
    * `http.api-spec` (safe; GET only): each GET operation's answer against its documented response schema, with undocumented fields named like rights, internal state, credentials, or personal data reported as `http.api.undocumented-field`. Versioned API paths (`/v2/`) are asked for at lower versions, after a version that can't exist shows how the API answers one it doesn't have. One still answering is `http.api.old-version`; one answering without credentials where the current version refuses is `http.api.old-version-unauthenticated`.
    * The OpenAPI parser keeps each operation's security requirement (`security`, including `[{}]` for anonymous) and success response shape (`allOf`, `oneOf`, `anyOf`, and `additionalProperties` understood). It also keeps operations with nothing to inject, which were dropped before.
  * More tests a pentester runs by hand, each checked on `test/labs/auth-abuse` (now six sites: vulnerable and fixed, with an emailed sign-in code, and with an authenticator app):
    * `auth.login.open-redirect` (new check `auth.login-redirect`, safe): the scan's account signs in at the sign-in page with `next=`, `returnUrl=`, and the like set, the page's own names first. A path on the site shows whether the name is honored. Then another host, three ways (`https://H/`, `//H/`, `/\H/`), made up under `.invalid`, with the browser's request answered in the browser.
    * `auth.email-change.unconfirmed`: after the account's address is changed, it signs in with the new one before the link sent to it is followed, or with no email to it at all. A page has to show it signed in, with nothing asking for the address.
    * `auth.totp.code-race` and `auth.totp.recovery-race`: four sessions, each signed in with the password, hold one code (or recovery code) at the prompt and send it at once. More than one signed in after is reported, where codes used one after the other are refused. A site whose password alone reaches signed-in pages isn't judged.
    * `auth.registration.email-markup`: a sign-up with `<s>` markup in the name, and the site's email carrying it unescaped. Only sign-up forms with a name field are tried.
    * `auth.registration.case-duplicate`: a sign-up with a registered address in the other case, taken as a new account. Shown by the page, or by a confirmation email where the address as it was got none, or another.
    * `auth.email-code.no-limit` (new check `auth.email-code`): in one sign-in, thirty wrong codes at the emailed-code prompt, then the emailed one signing in.
  * Tests a pentester runs by hand on sign-in, reset, and sign-up, for accounts the scan registers (`register:` and an inbox, `--level intrusive`). Each is checked on `test/labs/auth-abuse`, a site with each weakness and the same site done right, which the labs workflow runs:
    * `auth.lockout.race`: a sign-in with a wrong password is held in the browser and sent 20 times at once, each with a password of its own. Reported when more than 10 were checked before the account locked (the counter didn't keep up), or when the burst didn't lock it but 11 sent one at a time did. The burst waits for the rate limit to allow all 20 at once (`httpx.Client.Together`).
    * `auth.lockout.header-bypass`: with the account locked, it signs in with a made-up client address (TEST-NET-3) in `X-Forwarded-For` and nine other client-address headers, names the one that worked, and checks the account is still locked without it.
    * `auth.password-reset.token-race`: a fresh reset link's new-password submission is held and sent five times at once, each with a password of its own, and once more after them. Reported when more than one was answered as setting the password while the last was refused. The account's password is then found among those set.
    * `auth.password-reset.no-rate-limit`: unless the site already limited reset emails during the check, ten are asked for one right after the other, and all ten arriving is reported.
    * `auth.user-enum.registration`: the sign-up form, filled once with a registered account's address, saying it's taken.
    * `auth.registration.unverified-sign-in`: a new account signing in before its emailed confirmation link is followed (once a scan).
  * HTTP/2 request smuggling by Content-Length (`http.smuggling.h2`, technique H2.CL, `--level dangerous` only, for test systems): over HTTP/2, a `content-length` longer than the body is answered late three times while a matching one isn't (firm); then a `content-length` shorter than the body leaves the start of a GET of a random path behind, and a following GET of the target answered with that path's response makes it certain. The follow-ups wait a second for the front end to pool the back-end connection, then go out in a burst if they missed, and each carries a query of its own so no cache answers them (H2.TE's too). Validated on Varnish 6.6.0 with HTTP/2 on (CVE-2021-36740: certain on three runs of three) against 6.6.1 (nothing), in `test/labs/h2-smuggling`, which the labs workflow runs.
  * HTTP/2 header fields RFC 9113 forbids (`http.http2-headers`, OWASP ASVS V4.2.3, V4.2.4), sent raw over HTTP/2 (Go's client refuses to): a request with connection-specific fields (`connection`, `keep-alive`) answered as a plain one is `http.http2.connection-header`; one with a line break and a header of yawast's own in a value, `http.http2.crlf-header`; connection-specific fields in the server's own HTTP/2 responses, `http.http2.connection-header-sent`. `transfer-encoding` is never sent: behind a front end that downgrades to HTTP/1.1, it could smuggle a request.
  * Cross-site script inclusion (`auth.xssi`, OWASP ASVS V3.5.7): in signed-in scans, a script of the site's that names the signed-in account (its username or email address) with the session and not without it, so another site's `<script>` tag can read it.
  * Uploaded image metadata kept (`http.upload.metadata-kept`, low, V14.2.8): a JPEG whose EXIF holds a marker is served back with it.
  * Uploads not scanned for malware (`http.upload.no-malware-scan`, low, V5.4.3), from a new opt-in check, `http.upload-scan` (`--enable http.upload-scan`, intrusive): the EICAR anti-malware test file, uploaded through each upload form, is stored and served back. It's opt-in because anti-malware on the scanning machine, in CI, or on the network may flag the file. yawast holds it only obfuscated, decodes it to send it, and leaves it out of the report.
  * `--compliance asvs`: the report framed by the 345 requirements of OWASP ASVS 5.0.0, each named with its level. Requirements a scan can't observe, or yawast doesn't test yet, are listed as not testable, with a note saying which. Rules carry their ASVS requirements (`{"asvs": ["V3.4.1"]}`, SARIF tag `asvs:V3.4.1`). The mapping is `catalog/compliance/asvs.yaml`, generated from `dev-docs/asvs.md`.
  * PCI DSS 2.2.2 (vendor default accounts) now includes `auth.default-credentials`.
  * Format string injection (`inject.format`, OWASP ASVS V1.3.10): a printf directive (`%08x`) or a Python `str.format` field (`{0.__class__.__name__}`) in a parameter the page shows comes back replaced by its output (certain), or causes a runtime's error about missing format arguments (firm). Writing directives (`%n`) are never sent.
  * No sign-out control on signed-in pages (`auth.session.no-sign-out`, low, tentative, OWASP ASVS V7.4.4): the session test found no link or button labeled sign out, log out, or log off on the pages it searched, each loaded without an error.
  * File name injection in Content-Disposition (`inject.content-disposition`, V5.4.2): a parameter written into a download's file name, where a quote ends the name and adds a header parameter of its own (confirmed by parsing the header). Part of `inject.crlf`.
  * Type confusion (`inject.type`, low, V15.3.5): a query or form parameter sent as an array (`name[]=value`), or a JSON field sent as an array of its value, reaches code that fails on it, shown by PHP's, Node.js's, Python's, or Ruby's type error, which the value itself didn't cause.
  * OWASP ASVS level 3 hardening, reported as information: a cookie over 4,096 bytes, which browsers drop (`http.cookies.too-large`, low); an enforced Content-Security-Policy with nowhere to report violations (`http.csp.no-reporting`); an HTTPS site whose host publishes no Encrypted Client Hello configuration (`dns.ech.missing`); and, from the metadata of an OAuth provider on the site's own domain, no issuer in authorization responses against mix-up (`auth.oauth.no-iss-parameter`, low), pushed authorization requests not required (`auth.oauth.par-not-required`), no sender-constrained tokens (`auth.oauth.no-sender-constrained-tokens`), and only shared-secret client authentication (`auth.oauth.client-auth-shared-secret`).
  * Session tokens under 128 bits (`auth.session.under-128-bits`, low, OWASP ASVS V7.2.3): the part of a session cookie that changes can hold at most 64 to 127 bits, judged by its length and characters (an ASP.NET session ID's 24 characters, about 120). Under 64 is still `auth.session.short`.
  * Client-side HTTP parameter pollution (`inject.hpp`, OWASP ASVS V15.3.7): a parameter written into a page's links or form actions without URL encoding, so an encoded `&` in it adds a parameter of its own to them.
  * Mass assignment (`auth.mass-assignment`, signed-in scans, OWASP ASVS V15.3.3 and V8.2.3): a JSON update request a page's script sends (captured, not sent, by rendering) is tested on the scan's own record only, one whose GET names the scan's account in its username, login, or email field. The update keeps the page's fields at their current values and adds one the record shows but the page doesn't send: a text field set to a random marker (`auth.mass-assignment.field`), and at `--level dangerous` a role or admin field raised one step (`auth.mass-assignment.privilege`). Each is read back and restored, and the finding says whether the restore held.
  * Obsolete browser plug-ins (`http.content.obsolete-plugin`, OWASP ASVS V3.7.1): pages that embed Adobe Flash, Microsoft Silverlight, a Java applet, or an ActiveX control, which no current browser runs. Mentions in text, comments, and scripts don't count.
  * Common passwords accepted at registration (`auth.password-policy.common`, OWASP ASVS V6.2.4 and V6.2.12): once the password policy check knows a registration form's rules, it tries the two most common breached passwords that fit them (`password`, `Password1!`, `passwordpassword`, and the like). The server taking one means it checks no blocklist. On the server only, at `--level intrusive`, with one field spoiled so no account is made.
  * Default credentials (`auth.default-credentials`, intrusive, OWASP ASVS V6.3.2): a product's documented default account where the sign-in page names one (Grafana, Zabbix, GLPI, SonarQube, Nexus, Splunk, Graylog, Airflow, RabbitMQ, pfSense, Cacti, DVWA), then admin/admin, administrator/administrator, root/root, test/test, and guest/guest, on up to five sign-in forms, products' and admin consoles' first. Each attempt loads the page afresh for its cookies and form token, without the scan's session. A sign-in counts only when the page it leads to shows, with the new session, a sign-out control and no password form, which the same page without it doesn't; that session is then signed out, and nothing else is done with it. The scan's own accounts are never tried, and each account gets at most one guess, from a budget of failed sign-ins now shared with user enumeration that stays under the common lockout limit.
  * User enumeration's timing test reuses the response test's probe as its first sample: one guessed sign-in fewer per account.
  * Session cookies without a `__Host-` or `__Secure-` prefix (`http.cookies.prefix-missing`, info, OWASP ASVS V3.3.1 and V3.3.3): set over HTTPS with `Secure`, recognized by name or as a cookie signing in set. The finding suggests the prefix the cookie can take as it is set: `__Host-` with no `Domain` and `Path=/`, else `__Secure-`.
  * WebSockets over unencrypted `ws://` on HTTPS sites (`http.websocket.unencrypted`, OWASP ASVS V4.4.1): certain when the socket also opens over plain `ws://` (one handshake on port 80, after the `wss://` one); tentative when only the site's code names a `ws://` URL. A socket the code gives as `ws://` is now tested over `wss://` on an HTTPS site.
  * HSTS below a full policy (`http.headers.hsts.partial`, info, OWASP ASVS V3.4.1): a working `Strict-Transport-Security` header whose `max-age` is under a year, or that has no `includeSubDomains`. Under 180 days is still reported as weak.
  * Password fields that show the password (`http.content.password-shown`, OWASP ASVS V6.2.6): a text input the page marks as a password, by its `autocomplete` (`current-password`, `new-password`) or its name (`password`, `passwd`, `pwd`, and a few other languages' words), but not `type="password"`. Names such as `password_hint` and `reset_password_token` don't count; masking by CSS makes it tentative.
  * Tokens left in the browser after signing out (`auth.session.storage-kept`, OWASP ASVS V14.3.1): in signed-in scans, a token the site kept in `localStorage` or `sessionStorage` (the session's own cookie value or bearer token, or a JSON Web Token) that is still there once the browser is signed out. The finding says whether the sign-out sent `Clear-Site-Data`. Names and preferences kept on purpose aren't reported.
  * Password change forms that don't ask for the current password (`auth.password-change`, passive): a new password and its confirmation with no field for the current one, from the forms the scan has seen. Registration, reset links, invitations, and forced updates are left out. Checked against real applications' pages: WordPress's and Joomla's profile editors are found; Gitea, Django allauth, Devise, and Moodle ask for the current password.
  * Passwords and session IDs in URLs, and tokens, API keys, and personal data in URLs (`http.urls`).
  * Predictable session tokens (`auth.session-tokens`): twenty of each session or token cookie the site issues (to a new visitor, and, at `--level intrusive`, from forms with nothing to fill in, such as a Generate button) are checked for a counter, the time, an MD5, SHA-1, SHA-256, or SHA-512 hash of either, or fewer than 64 bits (DVWA's weak session IDs, at every level).
  * The sign-in password in a later response (`auth.password-returned`, passive, signed in): a page that shows it or fills it into a field, or an API that returns it, as is, HTML-escaped, or JSON-escaped. The evidence never shows the password.
  * Redirects that carry a whole page (`http.redirect-body`, passive): the application rendered the page, then redirected instead of stopping (execution after redirect). It's firm where the redirect goes to a sign-in page, the access check that didn't stop the request.
  * SQL statements in the values the site's own forms, links, and scripts send (`http.sql-params`, passive), matched strictly enough that English doesn't count.
* Access control:
  * Signed-in pages served without the session (`auth.anonymous-access`): each page the signed-in crawl reached is fetched again with no credentials. A page served the same way is reported where most pages beside it turn such a visitor away (an access check forgotten on one route), or where it shows the scan's account.
  * One account reaching pages the site shows only another (`auth.cross-account`, with a second account: `--login-user2`), in an API too: the ids the site shows only the first account are tried in the API's operations on the same kind of record. That finds Kimai's CVE-2026-28685, an invoice API that checks less than its pages, on 2.50.0 and not on 2.51.0. links the site shows the scan's account and not the second, such as an order in its list or an admin's menu item, are fetched as the second account. Those it's served the same are reported, each account's own name and menu aside. On DVWA it finds the low level's authorization bypass and not the high level's.
  * Access rules bypassed (`http.forbidden-bypass`), for the scan's own requests (what another account or a visitor is refused isn't retried as the scan, which would be served): URLs the site refused (401, 403) are asked for with the path written other ways (a trailing slash, `..;/`, `%2e`, upper case), with a front end's rewrite headers (`X-Original-URL`), and with loopback client addresses. A page that comes back counts only where the same way gets nothing for a path that doesn't exist.
  * The client's address taken from a header (`http.client-ip`): a page that shows the made-up address sent in `X-Forwarded-For` or a similar header. Pages that echo every header (`phpinfo()`) aren't counted.
* Server and configuration:
  * Unrestricted file upload (`http.upload`, intrusive): upload forms whose files the site serves (to anyone, without signing in), serves inline as HTML or SVG, or runs as PHP, JSP, ASP.NET, or SSI, past filters that check the declared type, the first bytes, a blocklist of extensions, or only the last one (`a.php.gif`). Every file is inert: an image holding a marker, HTML with no script, and server pages holding only a comment, which the server strips when it runs them. The files stay on the server, and the report lists them for removal.
  * CORS: look-alike origins (prefix, suffix, and unanchored subdomain patterns), any subdomain trusted, and `http://` origins trusted.
  * HTTP request smuggling (`http.smuggling`, intrusive): a front end and the server behind it disagreeing on where a request ends (CL.TE, TE.CL), with 16 forms of `Transfer-Encoding`. It uses timing only, so nothing is left on a connection the front end shares with other visitors, and a probe must be slow three times, with quick controls in between.
  * Pause-based desync (`http.desync`, intrusive): a server that answers a request whose body never comes and keeps the connection open, so the rest is read as a new request (Apache httpd before 2.4.53, Varnish before 7.0.2). At `--level dangerous`, `http.desync.confirm` confirms it, and finds client-side desync, by sending a request where the body belonged.
  * HTTP/2 support (`http.http2`): HTTP/2 offered, accepted without being offered (hidden behind ALPN), or h2c.
  * Web cache deception (`http.cache-deception`): a cache storing a visitor's own page under a URL it takes for a static file. yawast tries path mapping (`/account/x.css`), delimiters (`/account;x.css`, `%00`, `%23`, ...), paths the cache and the application resolve differently, and formats (`/account.css`), and reports the URL when it serves the visitor's page to a request with no cookies. Every URL has a random name in it, so no real visitor's page is replaced.
  * Cross-site WebSocket hijacking (`http.websocket`): WebSockets another site's page can open with the visitor's cookies. Sockets are found in the browser, in scripts (including socket.io, SignalR, ActionCable, Phoenix, SockJS, STOMP, and GraphQL subscription clients), and at usual paths, and opened from foreign, `null`, look-alike, subdomain, and `http://` origins. A finding needs the socket to answer a foreign origin as it answers the site, and to answer differently without the cookies; the cookies' SameSite setting decides the severity.
  * GraphQL: field suggestions with introspection off, exposed IDEs (GraphiQL, Playground, and others), batching, and CSRF.
  * `http.put` (intrusive): directories anyone can write files to with PUT. The test file is deleted afterwards.
  * `http.alias-traversal`: nginx's "off-by-slash" alias misconfiguration.
  * Passive: missing cross-origin isolation headers, duplicate cookies, passwords stored in cookies, and pages that send their full URL to other sites.
* Known vulnerabilities, each confirmed without harming the server:
  * Apache httpd path traversal (CVE-2021-41773, CVE-2021-42013) and mod_proxy SSRF (CVE-2021-40438).
  * Tomcat partial PUT (CVE-2025-24813) and RewriteValve traversal (CVE-2025-55752), and Tomcat's examples application left deployed.
  * WordPress wp2shell (CVE-2026-63030, CVE-2026-60137).
  * Spring4Shell (CVE-2022-22965) and React2Shell (CVE-2025-55182, CVE-2025-66478).
* Path traversal also reads `/WEB-INF/web.xml` on Java sites.

**Finding more to test**

* SOAP services are tested from their WSDL, whether found on the site, requested with `?wsdl`, or given with `--wsdl`.
* Cookies and headers the application reads are tested for injection. Before, they were sent but never tested.
* Parameters nothing on the site shows are found (`discovery.params`) and tested: common names and the site's own, sent 40 at a time with a value each, kept when their value comes back or they change the page (on forms at `--level intrusive`). Names the safety filter holds, and password and session names, are never sent (DVWA's CSP page, high level, reads an `include` its form lacks).
* OpenAPI PUT and PATCH operations are tested at `--level intrusive`.
* Forms are submitted the way a browser submits them, and every field is tested, including checkboxes, radio buttons, and selects.
* Open redirects are tested in every parameter.
* SQL injection covers more: time-based on Oracle and SQLite, more query contexts (`LIKE`, `ORDER BY`, `LIMIT`, `INSERT` values), escaped error messages, and errors from more databases.
* Every WordPress install on a site is checked, not only the first. WordPress users are found from author archives and the sign-in form too.
* A POST form's fields are also tried as cookies on the pages beside it, which finds a value stored in a cookie by one page and read by another (DVWA's blind SQL injection at the high level).
* Pages a script opens from an event handler (`onclick="popUp('cookie-input.php')"`) are crawled.
* An OpenAPI document whose server is a placeholder (`dvwa.test`, `example.com`, `localhost`) is tested where it's served from. Before, its operations were skipped as another host's.
* The browser DOM check also loads the pages of the GET forms the crawl found, where scripts reading the query find a value, and its payload escapes a `<select>`, where an image tag alone is dropped. Pages whose scripts read the URL, the referrer, the window's name, or messages are tested first.
* Open redirects behind a check that the target merely contains a value (DVWA's "info.php") are found: the marker host carries the original value in its query.
* File uploads send the form's submit button (servers often act only when it's there), try a PNG and a JPEG when a GIF is refused, and find the stored file's path in the page's text.
* A password change form whose fields are named `password_new` and `password_conf` is recognized.
* Single-page applications (validated on OWASP Juice Shop): an app whose shell is an empty custom element (Angular's `<app-root>`) is rendered; its routes are read from its script's router table and from the hash links it draws, and rendered one by one (`#/search`, or `/search` for an app routed by its path); the query parameters its code reads go to the DOM checks, one load per route; the paths its scripts name (`/profile`, the API) are fetched, and the server pages among them crawled; and, at `--level intrusive`, each rendered form is filled in and submitted with every request but GETs held in the browser, so the JSON a form's script would send becomes an injection point without being sent. Files are attached to file inputs, so an upload library's request is held too. A page that sends the browser to another site isn't read as this one's.
* A sign-in form that its script submits (a `<form>` with neither action nor method) is captured like one drawn without a form, so its API becomes an injection point; a click covered by a dialog or a cookie banner is made from the page's own script.
* Path parameters are taken from the API requests the site's scripts make, with the headers they sent (`/rest/track-order/1`), and NoSQL injection tests them with JavaScript (`$where`).
* XXE is tested in uploaded XML files, through the site's upload forms and the multipart requests its scripts send.
* Template and code injection look at the page a form's redirect leads to (post, redirect, get), where a saved value is shown; template injection saves again (twice at most) when another request replaced the value before it was shown.
* Code injection recognizes JavaScript sandboxes' parser errors (esprima, acorn, notevil, static-eval, safe-eval, vm2) and input evaluated as a whole value.
* Swagger UI pages that embed their document (swagger-ui-express) are read for the API's operations; `/api-docs/` and Prometheus `/metrics` are checked.
* JSONP is tried on the API requests the site's scripts made, and JWT forgery replays API requests before static files, and only counts those where the token decides the answer.
* A username and a password assigned one after the other in a script are reported as credentials.
* Validated on OWASP WebGoat: the crawl also starts from the page signing in led to (WebGoat's root is a 404 once signed in); a page linking to client-side routes (`start.mvc#lesson/SqlInjection.lesson`) is rendered, and routes written without a leading slash are followed as written; forms on a page the app isn't showing (a lesson's other pages) are filled in and submitted (held) too, so the requests the lessons' scripts build (XML for XXE) become injection points.
* SQL injection recognizes Java's embedded databases' errors: HSQLDB, H2, and Apache Derby.
* Validated with an authenticated scan of Gitea 1.21 (Go): Swagger UI pages that name their document in the mount element's attribute (`<div id="swagger-ui" data-source="/swagger.v1.json">`) have it read, so its operations are tested; Gitea's session cookie identifies it (and Go).
* Validated with an authenticated scan of Ghost 5.80 (Node.js; its admin an Ember app at `/ghost/`): client-side routes are found once per app, not once per site, so a site with two (a blog theme with its members' portal links, and its admin) has both apps' routes rendered (the admin's 28 had been missed: 3 injection points became 74); a page with nothing but scripts, or an Ember app's configuration `<meta>`, is a shell to render (Ember draws into `<body>`, with no mount element); and a lost session is confirmed at an API request the sign-in's own page made once signed in (Ghost's `users/me`), not only one the site's root makes (Ghost's root is its public blog).
* WordPress: a new check, `discovery.wp-rest`, reads the REST API index (`/wp-json/`, which every page links to) and fetches the plugins' GET routes, so they're pages and their declared parameters injection points; no page links to them. Hidden parameters are looked for on JSON pages too (the markers route's undeclared `fields`).
* Validated with an authenticated scan of an old WordPress (5.4.2) with vulnerable plugins: time-based SQL injection tries only MySQL's and SQLite's templates on WordPress (Magento: MySQL's), not every database's, unless `--stack off`; and an array field repeated with indexes (`menu-item-title[12]`, `[13]`, ..., one per item in WordPress's menu editor) is one injection point, not one per item.
* Reflected XSS is found in a JSON answer's field that is HTML the server built (with markup of its own), which the page writes as HTML, carrying the input unescaped.
* Java deserialization is found in a parameter named for an object or a token that a form leaves empty: a harmless serialized object is answered differently from a broken stream, which is answered as plain text is.

**Smarter payloads**

* Each parameter is first sent a character-survival probe: one request with the special characters, each between markers, that shows where the value lands and what each character becomes there (as sent, encoded, escaped, or removed). Cross-site scripting then sends only the payloads that can work there, and finds more: an HTML-encoded quote in an event handler (the browser decodes it before running the handler), and a backslash where quotes are escaped but backslashes aren't. Findings list what the probe saw. A page that encodes for HTML costs one request.
* Template, expression language, and code injection skip the payloads whose characters the input loses; SSI and ESI skip parameters whose `<` never comes back raw. The probe is sent once per parameter and shared.

**Fewer false positives**

* A JavaScript string in an event handler that's correctly escaped isn't reported as cross-site scripting: the handler payload now reads the string's quote from the code before the value.

* A calculator isn't reported as expression language injection: a multiplied result must be confirmed by joining two strings, which a math parser can't do.
* Spring4Shell probes up to 60 endpoints (was 20), skipping those whose extension belongs to another language, so it isn't crowded out on large sites.
* A `javascript:` URL reflected into an attribute where browsers don't run it (a style sheet link, an image, `<base>`) is no longer reported as cross-site scripting.

* Command injection must compute a value, so pages that echo the input back aren't reported. PowerShell is tested too.
* A time-based finding needs a delay that grows with the delay asked for. The delay is measured over the endpoint's own time, so a slow endpoint (DVWA's API pings a host for three seconds) is still tested, and time-based confirmations run one at a time: a server that handles a session's requests in turn (PHP) made one check's sleep look like another's.
* Request smuggling (CL.TE) isn't reported against a server alone that reads chunked bodies (Apache): the same request with a complete chunked body must be slow too.
* Conditions compared (SQL injection's boolean, XPath's, NoSQL's JavaScript conditions, LDAP's escapes and wildcards, fastjson's type lookup) must hold with the original value sent again between rounds, answered as before; a false condition answered with a server error needs two more rounds. A server whose answers change with its own state (WebGoat's lessons, under the scan's other requests) no longer looks injectable.
* The proxy check's probe of an invalid percent-encoding was reported at "http:/yw%zz": its URL keeps the host now.
* Time-based confirmation repeats the first delay and a control once more, and both must match their first timings: an endpoint slow at random (WordPress's `update-core.php?force-check`, which waits on wordpress.org) had matched the four timings by chance and been reported as command injection.
* A form's file input is sent with no file chosen (an empty filename, as browsers send it) in injection requests, so a server that stores each upload (WordPress's media-new.php) doesn't store one per request; `http.upload` tests uploads. A captured request's empty file part is still read as a file input.
* An authenticated scan of a single-page app keeps its session when the app's bearer token expires: a 401 anywhere (not only where this scan's client had been answered before; the app's API answered its browser) is checked at the session's check URL and the session restored, and the limit on signing in again is 10 times in a minute, not 10 times in a scan. A Directus scan with two-minute tokens had signed in again once, then sent 7,600 requests with an expired token. And a request the app's scripts made, tested as a point, carries the session's current bearer token rather than the one its browser held then; an `Authorization` of another scheme (an API key) is kept.
* Error messages: Node's sqlite3 driver's errors (`SQLITE_ERROR: no such column: ...`) are recognized as SQLite's.
* SQL injection by a database error isn't reported where the error is an unknown column (or table) and letters added to the value get it too: the value is a column name, quoted as one (Directus's `sort`, `aggregate`, and `groupBy`, through Knex, reported 28 times), not SQL. `http.errors.detailed` reports those errors instead, as errors the app shows.
* Safety: a scan of Gitea as its administrator archived both repositories, closed a pull request, reset the admin's queue settings, and added webhooks (which send requests wherever they point), an OAuth application, organizations, and repositories. Held now, unless `--destructive`: requests that save a resource's or an admin area's settings (`/owner/repo/settings`, `/admin/.../set`; the account's own profile and preferences are still tested), webhooks and OAuth applications, actions that archive, close, reopen, merge, transfer, fork, mirror, or initialize (in a path, a button, or an action's value), and requests that set a resource's state (`archived`, `visibility`, `is_admin`).
* Conditions compared (SQL injection's boolean, XPath's, NoSQL's, LDAP's) are sent false first in a second round, and code injection's syntax test once more broken first: a page whose answer depends on the requests before it (Gitea's file editor, which saves, then has nothing to save; its one-time flash cookie) answers by turn, not by condition.
* Safety: a scan of Mealie took it down: its bulk import from URLs (`POST /api/recipes/create-url/bulk`) started a background job per request, each holding a database connection while fetching the scan's values, until the app had none and answered nothing. Held now, unless `--destructive`: requests that make the server fetch in bulk or in the background (`scrape`, `create-url`, `from-url`, `import-url`), copies (`duplicate`, `copy`, `clone`: a second scan had Mealie duplicating recipes until it held 947,117 copies of their assets, at full CPU), event notifiers (`notifications`, `notifiers`: they then send messages wherever they point), and requests other than GET to an `/admin/` path (Mealie's admin API, `POST /api/admin/groups`), whatever the pages showed.
* Safety: a scan makes at most 25 records through any one endpoint (its method and path, IDs in the path generalized), unless `--destructive`. A request other than GET whose answer is 201 Created, carries (as JSON) an ID the endpoint hasn't answered with before, redirects to a record it hasn't led to before (a form's Post/Redirect/Get), or uploads a file accepted, made one; past the budget, the endpoint's writes aren't sent, and the report's `creation_budget_spent` lists it. Every injection request to a form or API that creates something had made a record: 929 collections on Ghost, 658 issues and pull requests on Gitea, and on Mealie, whose records relate to one another (each shopping list gets every label), tables that grew by the product and an app at full CPU.
* Safety: a path segment of many words run together (a controller's action: nopCommerce's `GET /Admin/Plugin/UninstallAndDeleteUnusedPlugins?names=...`) is judged like any other; only a slug, its words joined by hyphens or underscores (`/blog/how-to-delete-your-account`), is taken for a title. A scan sent payloads to that GET and uninstalled five plugins.
* A link to a slug isn't judged by its text: a product named "Ray-Ban Aviator Sunglasses" (`/ray-ban-aviator-sunglasses`) was held as a ban.
* `http.jwt` tries about 100,000 more HMAC secrets on the JWTs a site issues: [wallarm/jwt-secrets](https://github.com/wallarm/jwt-secrets) (MIT), secrets found in public code and documentation, after yawast's own list of defaults. Still passive and offline: a token takes about 40 ms, and at most 50 distinct tokens are tried per scan. The list is embedded gzipped (about 480 KB), read only when a scan finds an HMAC token, and refreshed weekly with the other third-party data (`scripts/update-jwt-secrets.sh`).
* The weekly refresh of the embedded error-message rules no longer undoes yawast's fixes to them: the embedded file is kept identical to upstream's, changes to upstream's rules (the ASP.NET stack frame kept to one line) are applied when the rules load, keyed by upstream's pattern, and yawast's own rules (Node's sqlite3 errors) are in a file of their own. A test fails when upstream changes a pattern yawast overrides, so the refresh's pull request is reviewed rather than merged over the fix.
* A new page on the website, [Levels](https://yawast.com/levels/), shows which checks each `--level` runs, what each check adds as the level rises, and how to leave out what a target can't take. Checks declare what they add above their own level (`escalates` in `yawast checks list --json`: an injection check's forms and time-based payloads at `intrusive`, `apps.react-source`'s Server Function calls at `dangerous`), and the check reference shows it too. A test keeps a check that tests for a higher level from leaving it undeclared.
* New check, `apps.react-source`: React Server Components sites affected by CVE-2025-55183 (GHSA-925w-6v3x-g4j4, Next.js GHSA-w37m-7fhw-fmv9, `app.react.cve-2025-55183`, medium), where a Server Function passed a reference to a Server Function gets the function itself, and one that stringifies its argument returns its compiled source. By version (tentative): Next.js before 15.0.6, 15.1.10, 15.2.7, 15.3.7, 15.4.9, 15.5.8, or 16.0.9 on the App Router, or React DOM 19.0.0-19.0.1, 19.1.0-19.1.2, or 19.2.0-19.2.1. Observed (certain), at `--level dangerous` only, since calling a Server Function runs it: the Server Functions the client code names are called with a random marker, and one that echoes it is passed a reference to itself; its source in the answer is reported by length and first characters, not kept. Checked against Next 16.0.8 (vulnerable) and 16.0.9 (fixed).
* New check, `apps.react-rsc-transport`: React Server Components sites affected by CVE-2026-126187 (GHSA-xqc2-xf4c-x3h3, `app.react.cve-2026-126187`, critical), where a typed array sharing its buffer with another is written as an empty row that still declares its length, so the reader takes the rows after it, and the request's values in them, for its data. Observed (certain): App Router pages' RSC payloads, fetched as Next's client router does with a random marker in each query parameter, with a binary row whose declared bytes begin with the next row, and whether the marker fell in them. Otherwise by version (tentative): Next.js 15.0.0 to 15.5.27 and 16.0.0 to 16.4.0 on the App Router, from `window.next` in its client code (Next patched its copy of React in place, so React's version string can't tell), or React DOM in the advisory's ranges for other frameworks. Nothing is injected. Checked against Next 16.4.0 (misframed on the edge runtime; its server render failed, 500) and 16.4.1.
* `apps.vite-files` also checks CVE-2023-34092 (GHSA-353f-5xf4-qw67, `app.vite.cve-2023-34092`, high): a root `.env` refused at `/.env` but served at `//.env`, asked with HEAD (no contents). The Vite checks fetch modules with `Accept: */*`, as a browser's scripts do: Vite 4 answers a page's Accept with `index.html`, even for `/@vite/client`, and the checks missed Vite 4 dev servers. Checked against Vite 4.3.8 (vulnerable) and 4.3.9 (fixed).
* New check, `apps.vite-rsc`: Vite dev servers running `@vitejs/plugin-rsc` before 0.5.6, vulnerable to CVE-2025-67489 (GHSA-j76j-5p5g-9wfr, `app.vite.cve-2025-67489`, critical), which import a server function's id from the request as given (the advisory's exploit names a `data:` URL). Without running anything: by the plugin starter's convention (`POST <page>_.rsc`, `x-rsc-action`), a missing module fails to import, and `node:path#sep` (a string) loads and fails when called, so the app renders; a fixed server refuses both alike. The Vite checks also find a dev server from the RSC plugin's browser entry, which loads `@vite/client` itself.
* New check, `apps.vite-files`: Vite dev servers exposed to the network that let files past `server.fs`, without reading one. CVE-2026-39363 (`app.vite.cve-2026-39363`, high): the HMR WebSocket's `fetchModule`, reachable with no token by a client that sends no Origin, is asked for a file that doesn't exist outside the project; a vulnerable server tries to read it (ENOENT), a fixed one refuses. CVE-2026-39364 (`app.vite.cve-2026-39364`, high): HEAD requests, which return no contents, for a root `.env` file: refused plain (403), served as a module with `?raw` and `?import&raw`. Checked against Vite 7.3.1 (both), 6.4.1 (the WebSocket), and 7.3.2 and 6.4.2 (fixed).
* New check, `apps.vite-external`: Vite dev servers exposed to the network, vulnerable to CVE-2026-140097 (GHSA-p4f5-76q4-ffq7, `app.vite.cve-2026-140097`, critical), whose `__vite-browser-external` virtual module writes the id from the URL into its code unescaped, which published exploits turn into reading any file and running code. On sites whose pages load `@vite/client`, it fetches the module with a backtick in its id, twice: a vulnerable server writes it into a template literal as is. Nothing is read or evaluated. Checked against Vite 6.4.5 and 8.3.6 with Rolldown 1.2.16 (vulnerable), and 6.4.6 and 8.3.7 (fixed); 8.3.6 installed today gets the fixed Rolldown, so the check looks at the module, not the version.
* Detailed errors: a match in a successful JSON answer's data (not in a field named error, message, exception, detail, trace, or the like) isn't reported: Keycloak's `/admin/serverinfo` names its database driver, and its LDAP provider's template holds `ou=groups,dc=example`. A matched error's text is capped at 300 bytes: a pattern that runs to the end of a line made an 800 KB finding of minified JSON.
* A URL whose path is sent as is (`URL.Opaque`, as cache deception's `/..;/` paths) is written with its host in the trace and in evidence, not as `http:/admin/realms`.
* The session guard reads a response's cookies by their last `Set-Cookie`: nopCommerce renews `.Nop.Customer` by clearing it and setting it again in one response, and each one was taken for a sign-out and checked (75,147 checks of the session, half a scan's requests).
* A header or cookie point refuses a payload with a line break or a NUL, which Go won't send: they were 81 failed requests, counted against the target's health.
* A field the scan's own sign-in name fills (`--login-user`), in a form that saves it, isn't injected into: nopCommerce's account page renamed the admin `scan@example.comyw3tqk18`, and a lost session couldn't be signed in again. Its other fields are; `--destructive` tests it too.
* A signed-in scan whose sign-in lands on a page anyone may see (a store's home) confirms a lost session at an account page that page links to ("My account", `/customer/info`), not at no page at all: before, a lost session went unnoticed.
* The administration area isn't found at a record named Admin: BookStack links its user Admin's profile (`/user/admin`) and its role Admin (`/settings/roles/1`) as "Admin", and their pages' links became the "administration", `/my-account` among them. The account's own forms were held, and its password change, without the current password, was dropped as an administrator's. A path whose last segment is an ID, or whose segment before it names users, roles, groups, tags, and the like, isn't a hub. The area found is logged under `--debug`.
* Safety: requests that write to a path that moves or converts a record (`move`, `convert`, `reparent`, `relocate`) are held. A BookStack scan turned its book into a shelf and its chapter into a book, and moved its pages.
* Two not-found answers (404 or 410) compare as the same page, whatever they show around it: BookStack's lists random books, the scan's own among them, and a code injection (critical) and two NoSQL injections were found between 404s for a draft already published. A status that changes, as 404 to 200, still counts.
* NoSQL injection's operator technique sends `$ne` between the plain value and `$eq`, the two it's compared with (and in reverse the second time), so a page that changes under the scan's other requests changes between them too.
* LDAP injection's condition technique sends one more control: the true condition on an attribute no entry has, which a filter finds nothing for. A full-text search (BookStack's `term`) or a page showing what it saved answers it like the true condition, and isn't reported (two high findings, both false).
* XPath injection's condition technique checks the true condition with a function XPath doesn't have, which fails in XPath, but answers like the true condition where the value is only text (one false high finding, on a page's markdown).
* Safety: a field whose name begins with `setting`, `settings`, or `config` (BookStack's `setting-app-name`, `setting-app-public`), or names an account's `roles`, holds a request that writes: BookStack's site settings and its user editor were held only through the false administration area above.
* A redirect whose Location isn't a URL (BookStack appends a form's `_return` to its origin: `http://127.0.0.1:9006ywmtqb5z`) is answered, not failed: Go's HTTP client refused such a response even when not following redirects, and the checks lost it, at the very sink they were testing (120 failed requests in one scan).
* An open redirect reached only through a form with an anti-forgery token is `inject.redirect.open.form`, at low severity: another site can't make a visitor's browser submit it. (BookStack 24.12's preferences redirect to `http://127.0.0.1:9006@evil.example/`, past a check of the URL's prefix, behind Laravel's CSRF token.)
* Password change: an administrator's form setting another account's password (a path to one account of many, with fields only an administrator sets: roles, groups, status), or any form in the administration area, isn't flagged: BookStack's `/settings/users/3`.
* Stack: Laravel's encrypted cookies (base64 of JSON with `iv`, `value`, and `mac`) identify it, whatever an application names them (BookStack's `bookstack_session` and `XSRF-TOKEN`).
* A form's method override (a hidden `_method` of PUT, PATCH, or DELETE: Laravel, Rails, Symfony) is sent as given, not injected into: the framework reads it to route the request before any code that could be a sink (1,749 requests in a BookStack scan).
* A target that limits how many requests it answers no longer blinds the scan. Before, Password Pusher's limit (Rack::Attack, 120 requests a minute) refused 8,757 of a scan's 11,252 requests, and the checks compared their payloads with its "Too Many Requests" page (one was a Windows file "included", certain). Now, when a request is refused (a 429, or a 503 with Retry-After):
  * Every request waits out the pause the target asks for, or a backoff.
  * The rate drops to half of what it was (once for a burst of refusals, not once each), and climbs back slowly while requests are answered.
  * The refused request is sent again. A refusal that lowered the rate (the client still learning the target's limit, from a fast start) isn't held against it; one still refused after four more tries, or twelve in all, gets no answer rather than the refusal, and the report is marked incomplete, with the advice to set `--rate` lower.
  * `stats.throttled_requests` counts the refusals, and `stats.throttled_rate` is the slowest rate.
* Pages that each view uses up are viewed once. A Password Pusher push says "This secret link and all content will be deleted in 49 more views"; a scan's payloads, each a view (338 to one push), expired the seeded pushes, as they would anyone's on a real instance. Now a page that counts down its own views ("N more views", "N views remaining") or is deleted once read ("This message will be deleted after viewing") is fetched once. Its later GETs, with any query, are held (`used up by viewing` in the trace), and the crawl's notes list them. `--destructive` sends them.
* The trace's `duration_ms` is the request's own time, without the waits before it was sent, and each try the target refused as too many is traced with the pause and rate it led to (`throttled`).
* `win.ini`'s sections (path traversal, XXE, XInclude) count only on a line of their own: a Rails form's `file_push[files][]` holds `[files]` too.
* Request smuggling tells a server alone (one that reads chunks, and waits on an unfinished one) from a front end and a server first, before repeating its probe: on Puma, behind nothing, a scan's smuggling took 4 minutes, not 11.
* Fewer wasted requests, each check sending its payloads only where they can work:
  * The shared probe records whether an input's value comes back anywhere (the response's body or headers, or the page a form leads to; when the probe's characters are refused, letters added to the value): template injection is tried only there, as its product can show nowhere else.
  * Open redirect sends its evasions only where the value is a redirect's target: the original value with a token, same-site, must come back in a Location header, a meta refresh, or a script.
  * Command injection leaves out separators the input loses (`;`, `|`, `&`, `$(`, a backtick, a quote), and XML injection its XInclude, XSLT, and markup where the input loses `<`.
  * SQL injection sends a numeric context's templates (and ORDER BY's) only to values that could be in one: a number (or a column's name); a quoted string's go to every value.
  * Path traversal tests only inputs holding a file or a path, by value (a slash, an extension) or name (file, page, path, template, lang, ...).
  * ReDoS probes only inputs likely matched against a pattern (an address, a formatted number, a name, a search), and none where the stack's regular expressions run in linear time (Go, Rust).
* Stack: more of what frameworks set or render is recognized: the cookies of Redmine and GitLab (Rails), Rack (Ruby), Directus (Node.js), CodeIgniter, CakePHP, Yii, and Drupal (`SESS` and a hash), Perl's CGI::Session and Mojolicious, and Koa; Rails' `authenticity_token` and ASP.NET's `__RequestVerificationToken` fields; and Symfony's profiler (`X-Debug-Token`).
* Stack: Django is identified, certainly, from the `csrfmiddlewaretoken` field its CSRF middleware renders; and a framework identified certainly from what its own code sets or renders (a cookie it names, a field it adds) makes its language certain too, so other languages' payloads are left out (`--stack off` sends them). A scan of NetBox (Django) had sent code injection's PHP, Ruby, Perl, and Node.js payloads: most of its 37,000 requests. A framework known from markup anyone could copy (`wp-content` links) still leaves its language firm.
* `--trace FILE` writes every request a scan makes, and every one it held back, as a JSON line: the time, the check that made it, the input an injection test was testing, the method, URL, status, duration, and size, an error, why a request wasn't sent (out of scope, would sign out, looks destructive, target down), and whether it was the session guard's own or sent signed out; the session's secrets are redacted. With `--debug`, a progress line every minute names the checks running and for how long, each one's requests in that minute, and the scan's requests, failures, and requests held: a scan that has stalled shows.
* A target that stops responding is noticed: after 20 requests in a row with no response, the target is asked for its home page; if that fails too, requests fail at once (not sent) rather than each waiting out its timeout, the target is asked again every 30 seconds, and the report is marked incomplete with when it stopped and the last request without an answer. A scan had waited on a target it took down for twenty minutes.
* Safety: an authenticated scan finds the site's administration area (the page linked as "Administration" or "Admin", or whose path ends in admin, and the pages it links to that the home page doesn't) and sends it nothing but GETs, unless `--destructive`; the HTTP client refuses the rest, whichever check asks (`held_requests`). A scan of Redmine as its administrator had saved its global settings (`/settings`, not under an `/admin/` path) and added a hundred trackers, issue statuses, enumerations, and groups. A project's visibility and modules (`is_public`, `enabled_module_names`) and memberships' roles (`role_ids`) are held as well.
* A password change form whose current password field is named plainly next to explicitly new ones (Redmine's `password`, `new_password`, `new_password_confirmation`) isn't reported as asking for no current password.
* A cookie set on cacheable responses is one finding (with how many pages, and examples), not one per page: NetBox's `csrftoken`, set on every page, was 452.
* Internal addresses in a page's code (`<pre>`, `<code>`) and in documentation a generator built (MkDocs, Sphinx, Docusaurus, VitePress: NetBox's manual) are examples, not disclosures.
* `X-Runtime` (how long a request took: a different value on every response) is reported once, not once per page (528 times on Redmine).
* Code injection's syntax test (an expression that leaves the page as it was, and the same with a stray `)` that doesn't) isn't tried in a language the stack firmly shows to be another: an input's validator rejecting unbalanced quotes or parentheses answers the same way (Gitea's branch names, reported as Perl injection in a Go app). Its other tests (evaluated output, errors, delays) still try every language.
* A form's anti-forgery token (`_csrf`, `csrf_token`, `csrfmiddlewaretoken`, `authenticity_token`, `__RequestVerificationToken`, `_wpnonce`, ...) isn't an injection point: it's sent as the page gave it. Every payload sent in it was rejected before the form's handler ran (Gitea answered 4,353 of a scan's requests with its CSRF failure), so the requests tested nothing; a scan of Gitea sends a quarter fewer requests, and its forms' other fields reach the handler.
* Pages with a section that changes on every load (a shop's "customers also viewed": four products of forty at random, a viewer count) are compared without that section: the stretches where two loads differ are found by aligning them, widened to the element that holds them (past list items the loads happened to share), and whatever is between the stable segments around them is left out of every comparison. Comparisons had seen such pages change by themselves and given up: a blind SQL injection on one wasn't found. A page that changes throughout (a soft 404 of random tokens) isn't treated so. Two loads that happen to agree in a small random value (the same viewer count) can still leave it out of what's learned.
* Pages that report how long they took (Gitea's footer: "Page: 12ms Template: 1ms") are compared without the times: they differed between identical requests at random, and boolean SQL, NoSQL, LDAP, and code injection reported 130 findings on Gitea that weren't.
* Safety: a link labeled Cancel, Back, Clear, or Reset isn't held by its label (its URL is still judged): Directus's "Cancel", with its icon's name, back to its roles list.
* Request smuggling (CL.TE) wasn't reported only behind a front end: Apache alone can be slow to answer the request right after a probe that waited, which looked like a front end cutting the complete chunked body short. That body is sent twice now, and both must be slow.
* Safety: a scan signed in to an administration area (WordPress's wp-admin) no longer installs, activates, or updates plugins, or saves the site's settings. Held back now, unless `--destructive`: links and forms whose action parameter installs, activates, enables, updates, upgrades, imports, publishes, approves, or saves (`action=install-plugin`, WordPress's second bulk-action menu `action2` too); links that carry a CSRF token (`_wpnonce`, `_token`, ...) and an action; and forms that set the site's address, name, or settings (`siteurl`, `home`, `blogname`, WordPress's `option_page`, a POST to an `options` page). A scan of a WordPress lab as its administrator had installed and updated plugins and set the site's address to a probe, breaking the site.
* Safety: stored XSS no longer fetches links that look destructive on the pages a submission led to (wp-admin's plugin list, after a form there: its Deactivate links). And a backstop: unless `--destructive`, the HTTP client refuses a GET whose URL alone looks destructive, whichever check asks for it, so a check that follows a link without asking can't send one; the report's `held_requests` counts them.
* A CSRF token check that rejects a stale token by redirecting, and says so on the page it leads to (DVWA), isn't reported as accepting an altered token.
* DOM XSS in a query parameter the app reads on every route is reported once, on its route, listing the others; a route's payload without slashes or quotes, and short, reaches a server that puts it in a path or a query of its own.
* Requests that fail in transport are retried, and the report counts the ones that still fail. A failed soft-404 check no longer makes every file in a directory look "found".
* Soft-404 pages that change with the URL are recognized.
* Version banners that hide the patch level (`Apache/2.4`) aren't reported as outdated unless the whole line is end of life.
* Wildcard DNS no longer makes every subdomain look like a takeover.
* Fixed noise on Tomcat and WordPress, such as findings from Tomcat's bundled docs and CORS findings on WordPress's REST API.

**TLS and connectivity**

* Certificates are checked even when Go can't complete the handshake (SSL 3.0, DSA certificates). A server with both RSA and ECDSA certificates has both checked, as do the servers behind DNS round robin.
* Symantec's distrusted PKI is identified, and `--debian-weak-keys` checks for Debian's weak OpenSSL keys (CVE-2008-0166).
* Older servers that only offer legacy TLS versions or ciphers can be scanned, instead of the scan failing.
* A TLS grade (`tls.grade`, an observation) by Qualys SSL Labs' SSL Server Rating Guide (2009r): A+ to F, T, or M, with the score (protocol, key exchange, and cipher strength), the rules that capped it, and the warnings that keep an A from A+, read from what the other TLS checks found and the HSTS header. Checked on badssl.com's hosts (TLS 1.0, RC4, 3DES, weak DH, expired, wrong host), www.ssllabs.com, and the export server in `test/labs/legacy-tls`.
* Client simulation (`tls.clients`): what 13 real clients would negotiate with the server (protocol, suite, and group), worked out from the enumeration with nothing more sent; current clients that can't connect are `tls.client.cannot-connect`. The clients' ClientHellos are captured from the clients themselves, weekly, on Linux, macOS, and Windows (`.github/workflows/update-tls-clients.yml`, which opens a pull request when one changes): Chrome, Firefox, Edge, Safari's URLSession, Windows' SChannel, Java 8 to 21, OpenSSL 1.0.1 to 3.0, Python, Node.js, and Go. Checked against those clients' real handshakes on five servers (`test/labs/tls-clients`): all 65 agree.
* `yawast tls --starttls` speaks LMTP, NNTP, ManageSieve (`sieve`), MySQL, and RDP too (`test/labs/starttls`: Dovecot, INN, xrdp, MySQL 8.4), and MS-SQL (`mssql`), whose TLS handshake runs inside TDS packets (`test/labs/mssql`: SQL Server 2022, matching nmap's reading).
* STARTTLS command injection (`tls.starttls.injection`, CVE-2011-0411): a harmless command sent with STARTTLS that the server answers over TLS. SMTP, LMTP, IMAP, POP3, FTP, NNTP, and ManageSieve; checked on Postfix 2.7.2 and 2.7.3 (`test/labs/starttls-injection`) and Dovecot, which refuses the command as TLS.
* A TLS remediation plan (`tls.remediation`, an observation): the smallest hardened configuration, in steps built from what the server has, each simulated against the captured clients to say what it fixes, which clients would lose access, and how many get a better connection; with the configuration for nginx, Apache, or HAProxy when that terminates TLS, and an OpenSSL cipher string. `test/labs/tls-remediation` applies the plan to a real nginx and rescans: the findings it named are gone, no client loses access, and nothing more is proposed.
* `auth.idle-timeout` (opt-in: the scan takes at least `--idle-timeout`, 15 minutes by default) signs in with a session of its own, leaves it unused, and reports it if it still works (`auth.session.idle-timeout`; NIST SP 800-53 AC-12 and SC-10, OWASP ASVS V7.3.1). Checked on `test/labs/idle-timeout`.
* With `--compliance nist-800-53`, two findings that only matter to systems held to it: cipher suites that aren't FIPS-approved (`tls.cipher.non-fips`: ciphers other than AES, MD5 MACs, and RSA key transport, by SP 800-52 Rev. 2 and SP 800-131A Rev. 2), and sign-in pages without a system use notification (`auth.use-notification.missing`, AC-8, tentative).
* A server clock minutes out of step with the scanning machine's, by its responses' `Date` headers (`http.clock-skew`), and a domain with a single name server or all of them in one subnet (`dns.ns.single`, `dns.ns.same-network`). Checked on Python's HTTP server under libfaketime (`test/labs/clock`) and with test DNS zones.
* `--compliance nist-800-53` frames the report by NIST SP 800-53 Rev. 5.2.0: the controls an external scan can show a failure of (46 yawast tests: access enforcement, publicly accessible content, configuration, authentication, transmission and cryptographic protection, session authenticity, flaw remediation, input validation, error handling, and more), with NIST's titles, and notable controls it can't observe. 525 of yawast's rules map to them; `dev-docs/nist-800-53.md` has the mapping and the gaps.
* `--ct-watch` (opt-in: it sends the host name to SSLMate's Cert Spotter API) lists the host's and its subdomains' unexpired certificates in Certificate Transparency logs by issuer (`tls.ct`, an observation, with the names they cover), and reports any from a CA the CAA records governing their names don't allow today (`tls.ct.caa-violation`): firm for certificates issued in the last 30 days, tentative for older ones, whose records may have changed since. `CERTSPOTTER_API_KEY` raises Cert Spotter's rate limit.
* A certificate calendar (`tls.calendar`, an observation): what will change for the certificate, by date. Its expiry, CA certificates that expire before it, the CA/Browser Forum's shrinking certificate lifetimes (200, 100, then 47 days, ballot SC-081) against its own, Chrome's distrust of P-256 CA keys, and a distrust date Mozilla has set for its root. A distrust date still to come is `tls.cert.ca-distrust-upcoming` (medium): renewals from that CA after it will fail. Mozilla's dates come from the CCADB, refreshed weekly, so its root phase-outs appear as Mozilla sets them.
* Session ticket keys (`tls.ticket-key`, an observation): the name of the key the server's tickets are encrypted with, and the server's other addresses that share it. With `--baseline`, a key unchanged for a day or more is `tls.ticket.key-not-rotated` (medium): its theft would decrypt every recorded session resumed with its tickets. Servers whose tickets don't show a key name are left alone. Checked on nginx with a ticket key file and with its own (`test/labs/tls-ticket-keys`).
* `yawast tls` works out the STARTTLS protocol when `--starttls` isn't given: from the greeting (SMTP, LMTP, FTP, POP3, IMAP, NNTP, ManageSieve, MySQL; a bare `220` that refuses `EHLO` is LMTP), or from the port for services that wait for the client (LDAP, XMPP, PostgreSQL, RDP, MS-SQL). The report says what it detected and how. Checked on Dovecot, INN, MySQL, and Postfix on nonstandard ports.
* ALPACA across the host's services (`tls.alpaca.cross-service`, low): an FTP or mail service on the site's host whose certificate is trusted for the site's name, and which completes a handshake offering only HTTP. Checked on Pure-FTPd (reported) and vsftpd 3.0.5, which enforces ALPN (`test/labs/tls-alpaca`). ProFTPD 1.3.8 takes any ALPN too.
* The certificate check no longer crashes when a STARTTLS upgrade fails (introduced with MS-SQL support in this release).
* `--tls-hosts all` checks the TLS of every host the application itself uses, as the crawl finds them (its API, asset, and login hosts in the target's domain, from pages, scripts, forms, and browser requests), and reports those configured differently from the target (`tls.hosts.inconsistent`, naming what each adds or lacks). The default stays the target alone; third-party hosts are listed (`http.origins`, an observation) but never scanned. Checked on `test/labs/tls-hosts`.
* `yawast tls` takes several targets, or a file of them (`--targets`), with a report per target in `--output-dir`.
* ClientHello intolerance also covers a ClientHello of 256 to 511 bytes (F5's), more than 128 cipher suites, and an empty last extension; and yawast pads its other ClientHellos past that size, as browsers do, so a server with F5's bug can be scanned at all.
* Each certificate chain is checked against Apple's, Google Chrome's, Microsoft's, Android's, and Java's root stores too, beside Mozilla's (the `tls.trust` observation, refreshed weekly: the first three from the CCADB, Android's from AOSP, Java's from the current Temurin JDK's cacerts); a chain some of them trust and others don't is `tls.cert.platform-trust`.
* Suites without forward secrecy that no simulated client would negotiate (the server offers ECDHE, which they all prefer) are the low `tls.cipher.no-forward-secrecy.fallback`, as 3DES and RC4 are; where clients would, `tls.cipher.no-forward-secrecy` names them. A CBC padding oracle whose reactions match CVE-2016-2107 (OpenSSL's AES-NI code) names it. The TLS labs run in CI (`.github/workflows/tls-labs.yml`) on changes to the TLS code, and weekly.
* Heartbleed is found on real OpenSSL: the probe's heartbeat is now 4 KiB, still echoing only its own bytes. During the handshake OpenSSL holds a smaller response in a 4 KiB write buffer it never flushed, so a vulnerable OpenSSL 1.0.1f went unreported. `test/labs/tls-vulns` checks the vulnerability probes against real vulnerable releases beside their fixes: OpenSSL 1.0.1f, g, h, and u (Heartbleed, CCS injection, SSL 2.0, POODLE, compression, the fallback SCSV), 0.9.8k (insecure renegotiation), 1.0.2g and h (the CBC padding oracle CVE-2016-2107), a weak ECDH curve, and Apache httpd 2.4.63 and 2.4.64 (Opossum).
* 3DES and RC4 that the server accepts but no simulated client would negotiate (the server prefers something stronger) are the low `tls.cipher.3des.fallback` and `tls.cipher.rc4.fallback`: SWEET32 and the RC4 attacks need the client itself to choose the suite. Where clients would, `tls.cipher.3des` and `tls.cipher.rc4` name them.
* `tls.dh.known-prime` recognizes nginx's built-in 1024-bit DH prime, shared by every nginx before 1.11.0 without `ssl_dhparam`.
* TLS probing is steadier over unreliable networks: a server closing without a word is asked twice more before it's taken as a refusal, and ClientHello intolerance needs three failures in a row while a plain ClientHello still works. Against badssl.com this had reported intolerance, and once TLS 1.2 as not offered, by mistake. `test/labs/legacy-tls` reproduces these cases (3DES and RC4 as a fallback and alone, DH groups, nginx's prime, and a proxy that drops connections), checked by its `findings.py`. The vulnerability probes retry such a drop too, before the server's first flight, where nothing it reacts to has been sent: ROBOT had given up on a flaky path instead of finding the oracle. `test/labs/robot` checks it with Erlang/OTP 20.1.6 (vulnerable, CVE-2017-1000385), 20.1.7, and OpenSSL, directly and behind the dropping proxy.
* Encrypted Client Hello (`tls.ech`): a handshake with the ECH configuration the host's HTTPS record publishes; accepted is the `tls.ech` observation, rejected is `tls.ech.rejected` (the published configuration out of date, or ECH off on the server). Checked live on cloudflare-ech.com, crypto.cloudflare.com, tls-ech.dev, and defo.ie, and with a wrong key against Cloudflare.
* BREACH (`http.breach`): over HTTPS, a page compressed with gzip or deflate that holds an anti-forgery token and echoes a query parameter in the same body (`test/labs/breach`).
* TLS findings name the attacks their weakness enables: SWEET32 (3DES), Bar Mitzvah and NOMORE (RC4), LUCKY13 (CBC), BEAST (CBC in TLS 1.0), FREAK and Logjam (export suites), Logjam (weak DH groups), and Raccoon (DH key reuse). Checked on badssl.com and an OpenSSL 1.0.1 export server (`test/labs/legacy-tls`).
* Requests send a browser's `Accept` headers, so bot filters don't show challenge pages instead of the site.

**Reporting**

* Four more compliance schemes for `--compliance`: `owasp-top10` (OWASP Top 10:2025), `owasp-top10-2021`, `cwe-top25` (MITRE's 2025 CWE Top 25), and `owasp-api` (OWASP API Security Top 10:2023). The Top 10s and the Top 25 come from the CWEs yawast's rules carry: a scheme's requirement may now list CWEs (`cwes:`), and takes every rule with one of them when it loads, so new rules are placed without editing it. Rules whose CWEs OWASP's lists miss (TLS, mail authentication, known CVEs as vulnerable components) are added by family. `scripts/cwe-schemes` fetches the sources (OWASP's category pages, MITRE's CWE API) and writes the schemes, with their coverage in `dev-docs/cwe-schemes.md`. 566 of 567 rules fall under an OWASP Top 10 category (2025 and 2021), 143 under the Top 25 (21 of its 25 testable), and 202 under the API Top 10.
* A check that crashes (a panic the engine contains) is told apart from one that fails: the terminal says it crashed, that it's a bug in yawast to report, and that the stack trace is in the JSON report; Markdown and HTML mark it; and SARIF's run is no longer `executionSuccessful` (an ordinary check failure leaves it so, as before). `CheckResult.Crashed` says which.
* `--format html`: a self-contained report with each finding's description, impact, remediation, and full HTTP evidence. It's ready for a penetration test report, and it prints cleanly.
* Every rule has a page on yawast.com with what it means and how to fix it. SARIF results link to these pages.
* The JSON report schema is published at https://yawast.com/schema/report.json. Report schema 1.6.0 adds the scan level, failed request counts, and rule impact and details.
* Boolean-based SQL injection findings include every response that was compared.
* In-band SSRF (`inject.ssrf`, no `--oob` needed): inputs that hold a URL or a host are given URLs whose content only a fetch could show:
  * the target's own page (its title), directly and through the loopback address on the target's port and common internal ones, then 127.0.0.1 written other ways (`127.1`, decimal, hex, `[::1]`, `0`) when the usual forms are refused;
  * an outside page (IANA's example domain);
  * `file:///etc/passwd` and `win.ini`;
  * a closed local port, whose HTTP client error shows the request was made.

  Each must show what the original value and an unfetchable URL don't.
* Cloud metadata reachable through the site (`inject.ssrf.cloud-metadata`, critical): the index of AWS's IMDSv1, Alibaba's, DigitalOcean's, OpenStack's, or Oracle's metadata service, never credentials. AWS's is also tried with its address written other ways (decimal, hex, octal, IPv6-mapped, short) past filters. Validated on Python (requests, urllib), PHP (`file_get_contents`, cURL), and Node.js (fetch) fetchers with a fake metadata service at 169.254.169.254: a string filter blocking the metadata address was passed with its decimal form (`test/labs/ssrf`).
* Remote file inclusion (`inject.rfi`, safe): inputs that hold a file or a path are given a `data:` URL whose content is PHP reversing a random string, plain and base64. It's reported when the response shows the result: the page included the URL and ran it. A page that only reads the URL shows the code, not its result, and nothing is written anywhere. Validated on PHP 8.3 with `allow_url_include` on: `include($page)` and `include($page . '.php')` were found; a page reading the URL and an allow-list weren't (`test/labs/rfi`).
* Blind code injection and template injection out of band (with `--oob`). For code, an expression in each language that looks up a host, in a form only that language parses. For templates, each engine's lookup: Jinja2, Mako, Tornado, Twig, Smarty, Nunjucks, EJS, Pug, ERB, FreeMarker, Velocity, Thymeleaf, Pebble, and Razor. Both find evaluation whose result, error, and timing never show. Validated in `test/labs/oob`:
  * code where nothing shows, in PHP, Python, Ruby, and Perl, each named correctly;
  * templates rendered for an email in Jinja2, Mako, Tornado, Twig, Nunjucks, EJS, Pug, and ERB;
  * safe twins quiet; Smarty 5, which refuses PHP functions by default, safe.
* Open proxies (`http.open-proxy`, safe): the server is sent requests for other hosts, by absolute URL (`GET http://example.com/`) and through `CONNECT` tunnels, and reported when it answers with IANA's example domain and CERN's first website, both pages its own answers lack. Requiring two pages on unrelated hosting (Cloudflare, CERN's own servers) keeps a CDN edge, which serves its other customers by host, from looking like a proxy. With `--oob`, a proxy that reaches only the callback host is found too.
* Routing-based SSRF (`http.host-routing`, safe): the target is requested with another host in the Host header, and reported when the front end answers with that host's page (the same two outside pages), or, with `--oob`, connects to the callback host.
* Cloud metadata through an open proxy, a tunnel, or Host routing (`inject.ssrf.cloud-metadata`): a proxy without internet access may still reach 169.254.169.254.
* Httpoxy (`http.httpoxy`, with `--oob`): a `Proxy` header naming a callback host, which CGI-style servers hand to the application as `HTTP_PROXY`, on the target and a few pages.
* SSRF through headers (`inject.ssrf`, with `--oob`): Referer, X-Forwarded-For, X-Forwarded-Host, X-Real-IP, True-Client-IP, X-Client-IP, Forwarded, and X-Wap-Profile, each with a callback host of its own, each reported once.

  Validated in `test/labs/open-proxy`, where dnsmasq and a self-hosted interactsh-server keep everything on the Docker network:
  * found: Squid with `http_access allow all`; Squid that tunnels to any port and forwards nothing else (found by `CONNECT`, metadata included); Apache with `ProxyRequests On`; nginx with `proxy_pass http://$host` (routing and proxy); PHP 7.0.8 FPM with Guzzle 6.2.0 (httpoxy, firm, since the proxied request carries the real host); a blog whose link checker fetches the Referer (certain) and whose stats resolve X-Forwarded-For (firm);
  * quiet: Squid as a reverse proxy, Apache `ProxyPass`, nginx to a fixed upstream, and `fastcgi_param HTTP_PROXY ""`.
* Shellshock (`apps.shellshock`, safe): CGI scripts (crawled ones under a cgi-bin directory or named `.cgi` or `.sh`, and common names under `/cgi-bin/`) are sent function definitions in headers that echo the product of two random numbers. A script is reported when the product comes back, since only a shell computes it. CVE-2014-6271 goes in User-Agent and X-Forwarded-For, and CVE-2014-6278 in a request of its own: once a bash patched for the first flaw refuses one definition, it imports no other. With `--oob`, a lookup finds scripts whose output doesn't show.
* Optionsbleed (`http.optionsbleed`, CVE-2017-9798): a few OPTIONS requests to the target and crawled directories. It's reported certain for an Allow header holding bytes that are no method, and firm for empty entries. It's tentative where every OPTIONS fails while GET works, on an affected version: httpd 2.4.25 and later answer 500 rather than send unprintable leaked bytes. The leaked bytes are never kept; the evidence shows the methods and the size of the rest.
* SOAP action spoofing (`http.soap-action`, safe): for an endpoint with two operations the WSDL gives, both read-only by their names, the first's body is sent with the second's action (SOAPAction, or SOAP 1.2's action parameter). It's reported (`http.soap.action-spoofing`) when the server runs either one rather than answering with a fault, saying which: a gateway that allows operations by the action is then passed by naming one and sending another. Validated in `test/labs/soap`: PHP's SoapServer and spyne ran the body's operation; Apache CXF, fixed for this in 2012 (CVE-2012-3451), refused.
* More files that shouldn't be served (`discovery.files`):
  * Terraform state (`http.files.terraform-state`): `terraform.tfstate`, its backup, and `.terraform/terraform.tfstate`;
  * a readable `WEB-INF` (`http.files.web-inf`): `/WEB-INF/web.xml`;
  * JetBrains project files (`http.files.ide-config`): `.idea/workspace.xml` and `dataSources.xml`;
  * configuration (`http.files.config`, each file reported): `.htaccess`, `web.config`, `appsettings.json` (and its environments), `phpunit.xml`, Spring's `application.properties` and `.yml`, Docker Compose, GitLab, Travis, and Bitbucket pipelines;
  * Rails' `config/database.yml` with a password (`http.files.credentials`).

  Each match needs the file's own structure, never an HTML page.
* PHPUnit's `eval-stdin.php` (`apps.phpunit`, CVE-2017-9841, safe): PHP that echoes a product is posted to `vendor/phpunit/phpunit/src/Util/PHP/eval-stdin.php` at the root and under crawled directories. It's reported when the product comes back.

  Validated in `test/labs/config-files`. nginx serving a project directory gave up every file; Apache httpd, which denies `.ht*`, gave up all but `.htaccess`. PHPUnit 5.6.2 in a served `vendor/` ran the code; 5.7.27 didn't. It also fixed `test-cgi`'s probe, which took the script's source (served as text when CGI is off) for its output.
* Debug output and tools (`http.debug`, safe):
  * debug logs in response headers (`http.debug.log-headers`): ChromeLogger (`X-ChromeLogger-Data`, `X-ChromePhp-Data`) and FirePHP's Wildfire headers (asked for once with `X-FirePHP-Version`, since FirePHP answers only clients that announce it), decoded, with an excerpt;
  * debug toolbars and profilers announcing themselves (`http.debug.toolbar`): Symfony's profiler (`X-Debug-Token`), Clockwork (`X-Clockwork-Id`), PHP DebugBar and Laravel Debugbar (`phpdebugbar-id`, or the toolbar in a page), MiniProfiler (`X-MiniProfiler-Ids`), and Django Debug Toolbar (in a page).

  Where a tool gives the ID of the request's stored record, one GET checks whether it can be read (`http.debug.data-readable`, high; `app.symfony.profiler` for Symfony). That store holds every user's requests, with their cookies, SQL, and configuration. Each tool is reported once. Validated in `test/labs/debug-tools` on each tool's real framework: Django Debug Toolbar, Laravel with Debugbar and Clockwork, Symfony's profiler, and rack-mini-profiler all had readable records; ChromePhp and FirePHP logs were decoded; Django with DEBUG off was quiet.
* Payment card numbers in pages (`http.content.card-number`, passive). It looks for 15 or 16 digits, plain or in the usual groups (4-4-4-4, or 4-6-5 for American Express), in HTML, JSON, XML, CSV, and plain-text responses. A number must pass the Luhn check and start as a real card of its length does: American Express, Visa, Mastercard, Discover, JCB, or UnionPay. Providers' published test numbers and placeholders (a few repeated digits, or a long run of one) are left out, and so are code examples in `<pre>` and `<code>`. One finding per page. Every number is masked to its last four digits everywhere in the evidence, so the report never holds one. Over about 50,000 local HTML, JSON, XML, text, and Markdown files, it found nothing once separators had to sit between every group.
* More look-alike CORS origins (`http.cors`), where a page allows the site's own origin with credentials, so runs an allow-list:
  * the site's name followed by a character browsers accept in host names and another domain (`https://example.com_.attacker.net`: `_` in every browser, and `` ` ``, `!`, `~`, and others in Safari), which passes a pattern that ends the name with a word boundary or "not a dot";
  * the site's name with a letter for the dot before its domain (`https://apixexample.com`, a domain anyone can register), for a pattern whose dots aren't escaped.

  Validated on Express's `cors` package in `test/labs/urls`: a pattern rejecting a dot or word character after the name passed with a backtick, and one rejecting only a dot passed with `_`.
* Request input written into cookies (`inject.crlf`), where a parameter's value shows up in a `Set-Cookie` header and no line break gets through. An appended `; ` and an attribute of yawast's coming back unencoded is cookie attribute injection (`inject.cookie.attribute`): an attacker's link sets the victim's cookie with the `Domain`, `Path`, or `Max-Age` they choose. The value alone is cookie poisoning (`inject.cookie.reflected`). Each parameter and cookie is reported once. Validated in `test/labs/cookie-injection`: hand-built headers in PHP and Express took attributes; PHP's `setcookie`, Flask's `set_cookie`, and Express's `res.cookie` encode the semicolon, so they plant the value only; an allow-list was quiet.
* Citrix NetScaler persistence cookies (`http.cookies.netscaler.ip-disclosure`, passive): an unencrypted `NSC_` cookie is decoded to the backend service's address and port, with the fixed XOR keys, and the virtual server's name, shifted one letter (CVE-2007-6192). Only internal addresses are reported, as for BIG-IP.
* JWT key URLs (`http.jwt.key-url-fetched`, with `--oob`): where a token decides the response, tokens whose `jku` (a JWK Set) or `x5u` (an X.509 chain) header names a URL on a callback host, signed with a key of yawast's. They're reported when the server fetches the URL: it takes its keys from where the token says. The callback serves no keys, so no forged token is ever accepted. Validated on PyJWT, with `PyJWKClient` given the token's own `jku` (found) and a fixed key set (quiet), in `test/labs/oob`.
* Text4Shell (`apps.text4shell`, CVE-2022-42889, with `--oob`): `${url:UTF-8:http://<host>/}` in each input where the stack shows Java. No script lookup is ever sent.
* Sample CGI scripts that print their environment (`http.files.cgi-env`): Apache's `printenv` and `test-cgi`, and `env.cgi`.

  Validated in `test/labs/cgi` and `test/labs/oob`:
  * Shellshock: Apache running a script under bash 4.3 as released (found by CVE-2014-6271), and with patch 26 (found by CVE-2014-6278); the image's patched bash was quiet.
  * Optionsbleed: httpd 2.4.27, with `.htaccess` files that `<Limit>` an unknown method, under traffic. It showed every tier as its method table filled: empty entries (firm), then leaked bytes (certain), then nothing but 500s (tentative). httpd 2.4.28 was quiet under the same traffic.
  * Text4Shell: a Java search page on Commons Text 1.9 was found certain; 1.10 was quiet.
* The open proxy lab added in this release had overwritten `test/labs/proxy`, the reverse proxy lab; it now lives in `test/labs/open-proxy`, and `test/labs/proxy` is restored.

**Signed-in scans and CI**

* OAuth 2.0 and OpenID Connect (`auth.oauth`, safe): yawast finds the flows a site sends browsers through. It looks at crawled pages and redirects, sign-in links and entry points (following their redirects), and sign-in forms that post to an SSO action, plus the provider's discovery metadata. It reports:
  * the provider sending a client's code to another site's redirect URI (another host, the host as a prefix, userinfo), or to one near the client's (a subdomain, another port, an extra path, path traversal, plain HTTP); certain when it redirects there;
  * an authorization request without `state` or without PKCE;
  * plain PKCE, the implicit flow, or the password grant accepted for the client seen;
  * open dynamic client registration.

  Validated on Keycloak with Grafana, Gitea, and oauth2-proxy as clients (`test/labs/oauth`).
* OAuth flows end to end (`auth.oauth-flow`, intrusive, with an account that signs in through the provider): yawast signs in while holding the provider's redirect back to the client, and sends it twice, with another state, and into another browser's sign-in (a code injected, which PKCE prevents). For public clients, it exchanges codes without the PKCE verifier and twice. On the lab, Gitea and oauth2-proxy (no PKCE) accepted another browser's code; Grafana and Keycloak's account console refused every attempt.
* The headless browser's window is a desktop's (1366x900), not Chrome's 800x600, so responsive pages show their controls rather than folding them into menus.
* Two-factor checks reach more apps:
  * Recovery codes are kept from a single scratch code (Gitea), or set up apart from the app after setup (BookStack, and Redmine after a current code). They're used through the prompt's "use a recovery code" page.
  * A plain "Delete" or "Remove" in the app's part of the settings turns it off (Keycloak, BookStack). That finding is firm rather than certain, since the session had just signed in.
  * Where pages differ in every session (WordPress's admin), signed in is judged by the page's status.
* Two-factor checks (`auth.totp`, intrusive, on an account the scan registered with an authenticator app): the session after the password reaching signed-in pages before the code (bypass); a code accepted twice; codes minutes away accepted; thirty wrong codes, then the right one, still signing in; a recovery code accepted twice; a secret under 128 bits, sent to another site while setting up, or shown again afterwards; and the app turned off without the password or a code. Validated in `test/labs/register` on Gitea, BookStack, Redmine, WordPress with Two Factor, Joomla, and Keycloak.
* Authenticator apps on registered accounts (`register: {totp: true}`): yawast finds the site's two-factor settings and presses through to setting up an app. It gives the password again if asked, and reads the secret from an `otpauth://` URI, the key shown for typing in by hand (revealing a hidden one), or the QR code itself, decoded from the page. It then enters the current code, keeps any recovery codes, and signs in with the code to prove it worked. Validated on Gitea, BookStack, Redmine, WordPress with the Two Factor plugin, Joomla, and Keycloak (`test/labs/register`).
* Fixes that came out of testing two-factor flows on real apps:
  * A page with a code field inside a larger form (WordPress's profile, with the Two Factor plugin) is no longer taken for a code prompt.
  * A code prompt that submits itself on the last digit no longer stalls the sign-in.
  * Scripts run in a page, and code entry, now give up after 30 seconds instead of waiting forever.
  * A sign-up form's words no longer include its action URL's query (Keycloak's token could read as "join"), and a page about a forgotten password is never a sign-up.
  * The inbox keeps polling through a failed read: a POP3 mailbox allows one session at a time.
* Email header injection (`inject.email-header`, intrusive, with an inbox that has plus-addressing or `oob: true`): forms that look like they send email (an address and a message, name, or subject) are filled in the browser, their request held, and sent again with the address, name, or subject ending in a line break and a `Cc:` header naming an inbox address. An email arriving with that Cc proves the field reaches the email's headers. CRLF and bare LF are tried, and forms posted by script as JSON are handled. Validated on a PHP contact form using `mail()` (found through the address and the name; the subject is safe, since PHP strips it), the same form validating its input (nothing), and WordPress with Contact Form 7 (nothing) in `test/labs/mailheader`. An auth section with only an inbox is now kept, for checks like this one that need no account.
* Password reset (`auth.password-reset`, intrusive, with an inbox): yawast follows the site's reset for an account whose email it reads. It reports a reset link built from a forged `Host`, `X-Forwarded-Host`, `X-Host`, `X-Forwarded-Server`, or `Forwarded` (password reset poisoning), and the account's link sent to a second address given as the field twice, an array, or a list. It also reports guessable tokens, `http://` links from an HTTPS site, and a reset page that sends its token to another site. For accounts it registered, it resets the password, and reports a link that works after a newer one was sent, a link that works twice, and sessions that survive the reset. Each new password becomes the account's. Sites that limit reset emails, saying so or not, are waited out within ten minutes. Validated on Gitea, BookStack, Redmine, WordPress, and Joomla (`test/labs/register`): Joomla with no `live_site` builds reset links from the Host header; Gitea's reset codes stay valid after newer ones are sent, until the password changes; Gitea and BookStack keep other sessions signed in after a reset.
* A sign-in refused on a page that still shows a sign-in form is no longer taken for a sign-in, however many password inputs the page has. Joomla shows a wrong password on its sign-in page, beside a sign-in module, and the scan took that for success.
* Registering accounts leaves a select the page has already chosen (a language, a time zone) as it is. Redmine's language select was set to its first option, Albanian.
* Registering accounts (`register:` in the auth section, opt-in): the scan makes up to five accounts, each with an inbox address (a plus-address, or an interactsh address) and a random password. It fills the site's sign-up form as a person would (the address, twice if asked; username; password twice; names; a required select or date; a required terms box) and skips honeypot fields. It picks a password that fits the form's stated rules (length limits, patterns, "letters and numbers only"), and retries with another password shape, address, or username when the site refuses. It follows later steps, a terms page, or an emailed code, then the emailed confirmation link, setting the password when that link asks for it (replacing a suggested one). A passwordless sign-up becomes a magic-link account. Only accounts that then sign in are kept. With no account given, the first is the scan's own, and the others give the access-control checks accounts to compare. A form with a CAPTCHA isn't attempted. A refused plus-address is reported, with what to do instead. Validated on Gitea 1.24, BookStack 24.12, Redmine 6.0, WordPress 6.8, and Joomla 5.3, several with strict password rules, mail read over POP3 from Mailpit (`test/labs/register`).
* A session that ends while the crawl is on pages it hasn't fetched yet is noticed. With a check page, a redirect to the sign-in page from any path is confirmed there, and the session restored. Before, only a path that had answered earlier counted, so the scan could go on signed out.
* Magic-link sign-in (`magic-link: {email, url}`): the sign-in page is given the address, and the link the site emails (on the target's host) is followed, or the code it emails entered. Following the link must start a session, so an expired link's page isn't taken for signed in. The link's token is redacted, and a lost session asks for a new link. Validated with Ghost 6 members (`test/labs/inbox`).
* An inbox (`inbox:` in the auth section) the scan reads the target's email in: a mailbox over IMAP (read-only, nothing marked read) or POP3 (nothing deleted), with implicit TLS, STARTTLS, or none, or addresses on the scan's interactsh server (`oob: true`). A code the site emails after the password, to sign in or as a second factor, is read from it and entered. Only mail to the account's address that arrived after the sign-in began counts. Validated with Ghost 6's emailed staff verification code, read from GreenMail over IMAP and POP3 (`test/labs/inbox`), and with interactsh-server's SMTP service. Emailed links (confirmation, magic sign-in) and registration build on it next.
* Several accounts, each with a role (`admin`, `user`, `guest`). `auth.cross-account` tries each account's pages as every other account with no more access. Peers are tried both ways, and a user or guest is tried on an administrator's pages (vertical privilege escalation). An administrator is never a reader. Each account besides the scan's is crawled, by GET and holding back anything that changes something or signs out, for the pages it's shown. A page several accounts reach is one finding naming them all. Without roles, the first account's pages are tried as each other account, as before. On Kimai 2.50.0 with two team leads and its super admin, it finds CVE-2026-28685 in both directions (each lead reading the other's invoice through the API; the second only by crawling bob's pages), nothing for the admin's pages, and nothing on 2.51.0.
* Recorded and scripted sign-ins (`script:` in an account) replay a Chrome DevTools Recorder recording (Export as JSON), or steps written by hand, for single sign-on, consent pages, and other sign-ins a form can't describe. `${user}`, `${password}`, and `${totp}` keep secrets out of the recording. Clicks and typing are real events, work through shadow DOM, and try each Recorder selector in turn (CSS, `aria/`, `xpath/`, `text/`, `pierce/`). A lost session replays the script. A recording that types a password itself is noted, and the password redacted. Validated by signing in to Keycloak's admin console through its OpenID Connect redirect (`test/labs/keycloak`).
* Passkeys. A `passkey` account signs in with one through Chrome's virtual authenticator, using the site's "sign in with a passkey" button or its username step. `form: {passkey: ...}` answers a security key asked for after the password. `yawast auth passkey register <page>` gives an account a passkey: it signs in with the password, adds one on the site's own page, and saves it to a file only you can read. A site that asks for a passkey or security key the scan doesn't have is no longer taken for signed in. The signature counter starts at the current time, so sites checking for cloned authenticators accept each scan. Validated with Gitea 1.24, registering and signing in, alone and as a second factor (`test/labs/passkey`), and with go-webauthn verifying real assertions in tests.
* Credentials from 1Password: `--login-1password ITEM` (and `--login-1password2`), or `1password:` on a `form`, `basic`, `digest`, or `ntlm` account, reads the item with the 1Password CLI (`op`): its username, password, and one-time password secret (so sites that ask for a code work too), and its website as the sign-in page when it's the target's. Any secret can be `{op: "op://Vault/Item/field"}`. Given values win over the item's, `op` is asked once when the scan starts, and its error says why a read failed (an item not found, `op` not installed or signed in). Validated with a real item signing in to Gitea through its two-factor page.
* The headless browser signs in as the scan's account whatever its method. Before, only a form sign-in reached it. It adds the account's headers, bearer or OAuth2 token, and cookies on the account's hosts, and answers Basic, Digest, and NTLM prompts, so single-page apps behind them render, and their routes and API calls are found and tested. A renewed token reaches it too. Validated with a single-page app behind Apache's Digest and Basic, behind NTLM, and over an OAuth2-protected API (`test/labs/http-auth`, `test/labs/oauth2`): each now has its report found and tested, where none was before.
* `--header` and `--cookie` go only to the target's site in the browser too. They had gone with its requests to every host a page loaded from.
* TOTP works where the code is asked for in the sign-in form itself, with the email and password kept, as Directus's single-page sign-in does (`test/labs/directus`).
* TOTP second factor (`totp` in a `form` account: the base32 secret or `otpauth://` URI). When the site asks for a one-time code after the password, the current one is entered, whether as one input (`autocomplete="one-time-code"`, or named like otp, passcode, or 2fa) or a row of one-digit boxes. A code is never entered twice, so signing in again within a time step waits for the next. A page asking for a code is no longer taken for signed in: without `totp`, the sign-in says it needs one. Validated with Gitea 1.21's two-factor sign-in (`test/labs/gitea`).
* HTTP Digest and NTLM accounts (`digest:`, `ntlm:`): the credentials answer the server's challenge, and are never sent ahead as a header. Digest's challenge is remembered, so each request after the first goes once. NTLM (also offered as Negotiate, as IIS does) authenticates a connection: an account's requests share one, so the handshake is done once, not per request. Validated with Apache's `mod_auth_digest` and an NTLM server built on pyspnego (`test/labs/http-auth`).
* `http.forbidden.bypass` asks for a refused page again as it was before trying a bypass, and no longer counts refusals from before the scan signed in. A site behind HTTP authentication had its target page reported as a bypass: refused when fetched before signing in, then served once signed in.
* An OAuth2 or command token that stops working is noticed wherever it's refused. The target page, which answered with the token at sign-in, confirms a 401 on any path. Before, only a path that had answered earlier counted, so a token that ran out on API paths the scan hadn't fetched yet went unrenewed.
* A token from a command (`command:` in an account): a program you name, such as a cloud CLI or a script, prints the token (or JSON with `access_token` and `expires_in`), and yawast sends it in `Authorization` or a header you choose. It runs the program again when a request shows the token lost, before an `expires_in` runs out, and every `every`. The program's standard error is never shown. Validated with `curl` fetching Keycloak's tokens (`test/labs/oauth2`): 3 tokens over a 39-second scan, none refused.
* OAuth2 client credentials (`oauth2:` in an account): an access token from the token endpoint, sent as a bearer token and renewed shortly before it expires, or as soon as a request shows it no longer works. Scope, audience, and further parameters are supported. The client authenticates with HTTP Basic, then in the form if the server refuses it. A refused request names the server's error. Validated with Keycloak (`test/labs/oauth2`): with 20-second tokens, a 39-second scan used 3, the API refused none, and the scan found what's behind them.
* Accounts can be described in a configuration file's `auth` section, each with its own sign-in method, lost-session hints, and hosts: a sign-in form, HTTP Basic, a bearer token, API key headers, or a cookie (a form can send headers too). Secrets come from a string, `{env: NAME}`, or `{file: PATH}` (Docker and Kubernetes secrets), and never print. A misspelled key is an error, not ignored. The `--login-*` flags still work and describe the same accounts. Either can supply the second account, which may sign in differently from the first.
* An account's session and credentials go only to the target's host, the hosts it lists, and those the app sent its token to while signing in. A request to any other host (a script on a CDN) goes without them.
* `yawast mcp --config` lets agents sign in as accounts the operator defines, by name, without seeing the credentials (`list_accounts`, and the scan tool's `accounts`). Each account lists the hosts it may be used on, and a scan of any other target can't use it.
* An account with credentials sent as they are (a token) is watched when it says how to tell a lost session (`check`). A confirmed loss marks the report incomplete, since such credentials can't be renewed.
* Signing in again after the session is lost happens in a browser context of its own (up to three tries), whose session is then given to the other tabs. On a site that keeps the sign-in form's token in the session (DVWA), the signed-out page loads of the browser checks replaced the token before the form was sent, and signing in again failed for the rest of the scan.
* Without `--login-check-url`, the page signing in led to confirms a suspected loss, if it needs the session (without it, it sends you to sign in). A 401 from an API that checks a token of its own (DVWA's `check_token`) no longer signs the scan in again each time, until it runs out of sign-ins.
* The session and LDAP sign-in checks sign in from browser contexts of their own. Before, they cleared the shared browser's cookies, signing the other browser checks out.
* A request to a sign-out link is never sent with the scan's session, whatever check makes it. A check that requested the site's PHP pages fetched DVWA's `logout.php` and signed the scan out mid-way, and the stored cross-site scripting check, running at that moment, was signed out.
* A redirect to the sign-in page from a page that answered while signed in is always confirmed afresh. Before, a check that the session was fine stood for five seconds, and a session lost within them went unnoticed.
* For a single-page app, a lost session is confirmed at one of the API requests it made once signed in that needs the session, and the CSRF check reads the SameSite of the session's cookies as the browser holds them (a cookie a script set has no Set-Cookie header).
* Analysis checks that read what rendering finds wait for it: checks of the same phase used to run at once.
* A data erasure request (`/dataerasure`, erasure) is held as deleting data.
* Sign-ins that ask for the username, then the password (on the next page, or shown once the username is entered), work; a username step that never leads to a password field, or a sign-in that ends back on a page asking for it, is reported as failed, not taken for a session.
* Session cookies scoped to a path reach it: a signed-in WordPress scan now crawls `/wp-admin/`, whose session cookie is `Path=/wp-admin`.
* Links with an empty `href` (script controls, such as Gitea's Sign Out) no longer mark the page they're on as signing out, which kept signed-in scans from testing it.
* Lost sessions are detected and restored automatically. `--logged-out-match`, `--login-check-url`, and `--logged-in-match` tell yawast how your app shows it.
* `--profile app` (and the Action's `profile` input) tests only the application. It leaves out TLS, DNS, and other deployment checks, for apps a CI job runs itself.
* Targets on `localhost` are scanned without a rate limit unless `--rate` is given.
* Releases carry build provenance (`gh attestation verify`), and the GitHub Action verifies it.

**Restored from yawast-ng**

* Opt-in checks: `network.ports` (the 999 most common TCP ports), `http.methods.probe`, and `http.hsts.preload`.
* X-Frame-Options values browsers ignore, insecure links on HTTPS pages, cacheable signed-in pages, and how the server answers missing pages.
* Cookies Go's parser rejects are checked anyway. PHP is read from phpinfo() pages, and WordPress's version from its sign-in page.
* DNS: Shodan and Censys links, DNSKEY key sizes, and SRV records.
* `--proxy` takes a bare `host:port`, and `--header` takes `Name=Value`.
* The default User-Agent follows earlier YAWAST releases again: a current Chrome User-Agent that includes `yawast/<version> (like YAWAST/0.11.0/PY)`.

**Other**

* The browser checks run in parallel, so they finish much sooner.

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
