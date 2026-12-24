# yawast and OWASP ASVS 5.0

How far yawast verifies the [OWASP Application Security Verification Standard
5.0.0](https://github.com/OWASP/ASVS/tree/v5.0.0) (May 2025; 345
requirements), level by level, and what to build next. The requirement list is
the release's `flat.json`, so the IDs and levels are ASVS's own. The summaries
are shortened; the standard has the full text.

ASVS is written for people who can read the code and the documentation, so
much of it is out of a scanner's reach. The status says how much of a
requirement an outside test can show, and whether yawast does it:

- ✅ **covered**: yawast tests it as far as an outside scan can (some of it
  only in signed-in scans, with `--auth`).
- 🟡 **partly**: yawast tests part of it, or a narrower version. The note
  says which part is missing.
- ❌ **nothing yet**: a scan could test it, and yawast doesn't.
- ⛔ **can't be detected**: documentation, process, logging, or internals a
  scan can't see, or tests that would need load, races, crashes, or more
  access than yawast takes.

A ✅ is not a pass. It means yawast reports the failures it can see: a
clean result says yawast found none, not that the requirement is met.

## Summary

| Level | Requirements | ✅ | 🟡 | ❌ | ⛔ |
|---|---|---|---|---|---|
| L1 | 70 | 47 | 14 | 2 | 7 |
| L2 | 183 | 58 | 30 | 4 | 91 |
| L3 | 92 | 31 | 8 | 0 | 53 |
| All | 345 | 136 | 52 | 6 | 151 |

## Next

The ❌ items left, and why each waits.

1. **Rarely reachable:** memcached commands (V1.3.9) and LaTeX (V1.2.8) need
   an application that passes input to them and shows the result; OAuth code
   lifetime and refresh-token replay (V10.4.3, V10.4.5) need a client's
   tokens; WebRTC (V17.1.1, V17.2.2) a media server.

`--compliance asvs` frames a report by this mapping: its scheme,
`internal/rules/catalog/compliance/asvs.yaml`, is generated from the tables
below, so a change here belongs there too.

## Level 1

### V1 Encoding and Sanitization

| ID | Requirement | Status | yawast |
|---|---|---|---|
| V1.2.1 | Output encoding for an HTTP response, HTML document, or XML document is relevant for the context required, such as encoding the relevant… | ✅ | `inject.xss.*` (HTML, attribute, script, URL contexts), `inject.crlf`, `inject.css.reflected` |
| V1.2.2 | When dynamically building URLs, untrusted data is encoded according to its context (e.g., URL encoding or base64url encoding for query… | 🟡 | `inject.hpp.client` (values not URL-encoded in links), `inject.link.reflected`, `inject.xss.dom` (javascript: URLs) |
| V1.2.3 | Output encoding or escaping is used when dynamically building JavaScript content (including JSON), to avoid changing the message or… | ✅ | `inject.xss.reflected` in script contexts, JSON served as HTML, `inject.json` (a value that closes its string and adds a member to a JSON response) |
| V1.2.4 | Data selection or database queries (e.g., SQL, HQL, NoSQL, Cypher) use parameterized queries, ORMs, entity frameworks, or are otherwise… | ✅ | `inject.sqli`, `inject.sqli.second-order`, `inject.nosqli`, `http.sql-statement` |
| V1.2.5 | Application protects against OS command injection and that operating system calls use parameterized OS queries or use contextual command… | ✅ | `inject.cmdi`, `app.bash.shellshock` |
| V1.3.1 | All untrusted HTML input from WYSIWYG editors or similar is sanitized using a well-known and secure HTML sanitization library or… | 🟡 | `inject.xss.stored`, `inject.xss.blind`; rich-text editors not targeted specifically |
| V1.3.2 | Application avoids the use of eval() or other dynamic code execution features such as Spring Expression Language (SpEL) | ✅ | `inject.code`, `inject.el`, `inject.ssti`, `app.commons-text.cve-2022-42889`, `app.spring.cve-2022-22965` |
| V1.5.1 | Application configures XML parsers to use a restrictive configuration and that unsafe features such as resolving external entities are… | ✅ | `inject.xxe`, `inject.xinclude`, XXE in uploads |

### V2 Validation and Business Logic

| ID | Requirement | Status | yawast |
|---|---|---|---|
| V2.1.1 | Application's documentation defines input validation rules for how to check the validity of data items against an expected structure | ⛔ | documentation or process |
| V2.2.1 | Input is validated to enforce business or functional expectations for that input | 🟡 | `logic.client-limits` (intrusive): numbers, dates, choices, and text past the limits a page's HTML or script, or an API's description, sets, stored or used by the server; what the rules should be, where nothing states one, needs the business |
| V2.2.2 | Application is designed to enforce input validation at a trusted service layer | 🟡 | `logic.client-limits` (intrusive): limits that only the browser enforces (HTML attributes, scripts, hidden prices, read-only fields), shown by the value stored past them; only where the site shows the value again |
| V2.3.1 | Application will only process business logic flows for the same user in the expected sequential step order and without skipping steps | ⛔ | business flows |

### V3 Web Frontend Security

| ID | Requirement | Status | yawast |
|---|---|---|---|
| V3.2.1 | Security controls are in place to prevent browsers from rendering content or functionality in HTTP responses in an incorrect context… | 🟡 | `http.headers.x-content-type-options.missing`, `http.headers.content-type.missing`, JSON served as HTML, `http.upload.active-content` |
| V3.2.2 | Content intended to be displayed as text, rather than rendered as HTML, is handled using safe rendering functions (such as… | ✅ | `inject.xss.dom`, `inject.xss.dom.flow` (browser taint tracking) |
| V3.3.1 | Cookies have the 'Secure' attribute set, and if the '\__Host-' prefix is not used for the cookie name, the '__Secure-' prefix must be… | ✅ | `http.cookies.secure.missing`, `.prefix-invalid`, `.prefix-missing` (session cookies), `.prefix-missing-other` (every other cookie, listed once, info) |
| V3.4.1 | A Strict-Transport-Security header field is included on all responses to enforce an HTTP Strict Transport Security (HSTS) policy | ✅ | `http.headers.hsts.missing`, `.hsts.weak` (under 180 days), `.hsts.partial` (under a year, or no includeSubDomains) |
| V3.4.2 | Cross-Origin Resource Sharing (CORS) Access-Control-Allow-Origin header field is a fixed value by the application, or if the Origin HTTP… | ✅ | `http.cors.*` |
| V3.5.1 | Verify that, if the application does not rely on the CORS preflight mechanism to prevent disallowed cross-origin requests to use… | ✅ | `http.csrf.*` |
| V3.5.2 | Verify that, if the application relies on the CORS preflight mechanism to prevent disallowed cross-origin use of sensitive… | 🟡 | `http.csrf.header-not-validated`, `http.graphql.csrf` |
| V3.5.3 | HTTP requests to sensitive functionality use appropriate HTTP methods such as POST, PUT, PATCH, or DELETE, and not methods defined by… | 🟡 | `http.csrf.get-state-change` (GET forms that look state-changing, tentative), `http.graphql.csrf` (mutations over GET); Sec-Fetch-* enforcement not tested |

### V4 API and Web Service

| ID | Requirement | Status | yawast |
|---|---|---|---|
| V4.1.1 | Every HTTP response with a message body contains a Content-Type header field that matches the actual content of the response, including… | ✅ | `http.headers.content-type.missing`, `.content-type.charset-missing` |
| V4.4.1 | WebSocket over TLS (WSS) is used for all WebSocket connections | ✅ | `http.websocket.unencrypted`: on HTTPS sites, sockets that also open over ws://, or that the code opens over ws:// |

### V5 File Handling

| ID | Requirement | Status | yawast |
|---|---|---|---|
| V5.2.1 | Application will only accept files of a size which it can process without causing a loss of performance or a denial of service attack | ✅ | `http.upload.size-unlimited` (`--level dangerous`): a 64 MiB upload stored and served back |
| V5.2.2 | When the application accepts a file, either on its own or within an archive such as a zip file, it checks if the file extension matches… | 🟡 | `http.upload.*` |
| V5.3.1 | Files uploaded or generated by untrusted input and stored in a public folder, are not executed as server-side program code when accessed… | ✅ | `http.upload.executed`, `app.tomcat.put-rce`, `app.tomcat.cve-2025-24813` |
| V5.3.2 | When the application creates file paths for file operations, instead of user-submitted filenames, it uses internally generated or… | ✅ | `inject.path-traversal` |

### V6 Authentication

| ID | Requirement | Status | yawast |
|---|---|---|---|
| V6.1.1 | Application documentation defines how controls such as rate limiting, anti-automation, and adaptive response, are used to defend against… | ⛔ | documentation or process |
| V6.2.1 | User set passwords are at least 8 characters in length although a minimum of 15 characters is strongly recommended | ✅ | `auth.password-policy.min-length`, `.min-length-single-factor` |
| V6.2.2 | Users can change their password | ✅ | `auth.password-change.missing` (tentative: no change form in a signed-in crawl) |
| V6.2.3 | Password change functionality requires the user's current and new password | ✅ | `auth.password-change.no-current` |
| V6.2.4 | Passwords submitted during account registration or password change are checked against an available set of, at least, the top 3000… | ✅ | `auth.password-policy.common` (registration, on the server at `--level intrusive`), `auth.password-change.common-accepted` (a password change on the account the scan registers): two of the most common passwords that fit the rules |
| V6.2.5 | Passwords of any composition can be used, without rules limiting the type of characters permitted | ✅ | `auth.password-policy.composition`, `.characters` |
| V6.2.6 | Password input fields use type=password to mask the entry | ✅ | `http.content.password-shown` |
| V6.2.7 | "paste" functionality, browser password helpers, and external password managers are permitted | ✅ | `auth.password-policy.password-managers` |
| V6.2.8 | Application verifies the user's password exactly as received from the user, without any modifications such as truncation or case… | ✅ | `auth.password.case-insensitive`, `auth.password.truncated` (the scan's account, password varied), `auth.password-policy.max-length` |
| V6.3.1 | Controls to prevent attacks such as credential stuffing and password brute force are implemented according to the application's security… | ✅ | `auth.lockout.missing`, `auth.lockout.race` (wrong passwords sent at once), `auth.lockout.header-bypass` (a lock kept by a client address from `X-Forwarded-For`) |
| V6.3.2 | Default user accounts (e.g., "root", "admin", or "sa") are not present in the application or are disabled | ✅ | `auth.default-credentials` (intrusive): products' documented defaults and five generic pairs on sign-in forms, one guess per account, admin consoles first; `app.tomcat.manager-password` |
| V6.4.1 | System generated initial passwords or activation codes are securely randomly generated, follow the existing password policy, and expire… | ✅ | with `register:` and an inbox: `auth.activation.weak-token`, `auth.activation.reusable`, `auth.activation.login-reusable`, `auth.initial-password.weak`, `auth.initial-password.reusable` (expiry by time not tested) |
| V6.4.2 | Password hints or knowledge-based authentication (so-called "secret questions") are not present | ✅ | `auth.password-policy.kba` |

### V7 Session Management

| ID | Requirement | Status | yawast |
|---|---|---|---|
| V7.2.1 | Application performs all session token verification using a trusted, backend service | ⛔ | internal implementation, not visible from outside |
| V7.2.2 | Application uses either self-contained or reference tokens that are dynamically generated for session management, i.e | ⛔ | internal implementation, not visible from outside |
| V7.2.3 | If reference tokens are used to represent user sessions, they are unique and generated using a cryptographically secure pseudo-random… | ✅ | `auth.session.short` (under 64 bits), `auth.session.under-128-bits` (under 128), `auth.session.predictable` |
| V7.2.4 | Application generates a new session token on user authentication, including re-authentication, and terminates the current session token | ✅ | `auth.session.fixation`; `auth.mfa.session-not-rotated` (at the second factor) |
| V7.4.1 | When session termination is triggered (such as logout or expiration), the application disallows any further use of the session | ✅ | `auth.session.logout`, `auth.session.websocket-after-sign-out` (the site's WebSockets too) |
| V7.4.2 | Application terminates all active sessions when a user account is disabled or deleted (such as an employee leaving the company) | ✅ | with `register:` and an inbox: `auth.session.kept-after-delete` (self-service deletion); with an account with `role: admin` too, `auth.session.kept-after-disable` (an administrator disabling or deleting the account); both on accounts the scan made |

### V8 Authorization

| ID | Requirement | Status | yawast |
|---|---|---|---|
| V8.1.1 | Authorization documentation defines rules for restricting function-level and data-specific access based on consumer permissions and… | ⛔ | documentation or process |
| V8.2.1 | Application ensures that function-level access is restricted to consumers with explicit permissions | 🟡 | `auth.access.unauthenticated`, `auth.api.unauthenticated`, `.fake-credential` (API operations without credentials, or with made-up ones), `http.api.old-version-unauthenticated`, `app.admin-panel`, `http.forbidden.bypass` |
| V8.2.2 | Application ensures that data-specific access is restricted to consumers with explicit permissions to specific data items to mitigate… | 🟡 | `auth.access.idor` |
| V8.3.1 | Application enforces authorization rules at a trusted service layer and doesn't rely on controls that an untrusted consumer could… | 🟡 | `auth.access.unauthenticated`, `http.forbidden.bypass` |

### V9 Self-contained Tokens

| ID | Requirement | Status | yawast |
|---|---|---|---|
| V9.1.1 | Self-contained tokens are validated using their digital signature or MAC to protect against tampering before accepting the token's contents | ✅ | `http.jwt.signature-not-verified` |
| V9.1.2 | Only algorithms on an allowlist can be used to create and verify self-contained tokens, for a given context | ✅ | `http.jwt.alg-none`, `.none-accepted`, `.embedded-key-accepted` |
| V9.1.3 | Key material that is used to validate self-contained tokens is from trusted pre-configured sources for the token issuer, preventing… | ✅ | `http.jwt.key-url-fetched` (jku, x5u), `.embedded-key-accepted`, `.kid-path-traversal` |
| V9.2.1 | Verify that, if a validity time span is present in the token data, the token and its content are accepted only if the verification time… | ✅ | `http.jwt.no-expiry`, `http.jwt.expired-accepted` (the site's own token sent again after its exp, when that comes within minutes; an expired copy signed with a common HMAC secret) |

### V10 OAuth and OIDC

| ID | Requirement | Status | yawast |
|---|---|---|---|
| V10.4.1 | Authorization server validates redirect URIs based on a client-specific allowlist of pre-registered URIs using exact string comparison | ✅ | `auth.oauth.redirect-uri`, `.redirect-uri-loose` |
| V10.4.2 | Verify that, if the authorization server returns the authorization code in the authorization response, it can be used only once for a… | ✅ | `auth.oauth.code-reuse` |
| V10.4.3 | Authorization code is short-lived | ❌ | authorization code lifetime (a 10-minute wait) |
| V10.4.4 | For a given client, the authorization server only allows the usage of grants that this client needs to use | ✅ | `auth.oauth.implicit`, `.password-grant` |
| V10.4.5 | Authorization server mitigates refresh token replay attacks for public clients, preferably using sender-constrained refresh tokens,… | ❌ | refresh token replay for public clients |

### V11 Cryptography

| ID | Requirement | Status | yawast |
|---|---|---|---|
| V11.3.1 | Insecure block modes (e.g., ECB) and weak padding schemes (e.g., PKCS#1 v1.5) are not used | ✅ | `tls.robot` (PKCS#1 v1.5), `http.cookies.ecb` (repeated ciphertext blocks in a cookie) |
| V11.3.2 | Only approved ciphers and modes such as AES with GCM are used | 🟡 | `tls.cipher.*`, `ssh.cipher.*` |
| V11.4.1 | Only approved hash functions are used for general cryptographic use cases, including digital signatures, HMAC, KDF, and random bit… | 🟡 | `tls.sigalg.*`, `tls.cert.signature-*`, `mail.dkim.sha1`, `ssh.hostkey-alg.sha1` |

### V12 Secure Communication

| ID | Requirement | Status | yawast |
|---|---|---|---|
| V12.1.1 | Only the latest recommended versions of the TLS protocol are enabled, such as TLS 1.2 and TLS 1.3. The latest version of the TLS… | ✅ | `tls.protocol.*` |
| V12.2.1 | TLS is used for all connectivity between a client and external facing, HTTP-based services, and does not fall back to insecure or… | ✅ | `http.https.missing`, `.no-redirect`, `http.content.mixed-content`, `.insecure-form` |
| V12.2.2 | External facing services use publicly trusted TLS certificates | ✅ | `tls.cert.untrusted`, `.expired`, `.hostname-mismatch`, `.distrusted-ca` and the rest |

### V13 Configuration

| ID | Requirement | Status | yawast |
|---|---|---|---|
| V13.4.1 | Application is deployed either without any source control metadata, including the .git or .svn folders, or in a way that these folders… | ✅ | `http.files.git`, `.svn`, `.hg`, `.bzr`, `.cvs` |

### V14 Data Protection

| ID | Requirement | Status | yawast |
|---|---|---|---|
| V14.2.1 | Sensitive data is only sent to the server in the HTTP message body or header fields, and that the URL and query string do not contain… | ✅ | `http.content.sensitive-url`, `auth.password.in-url`, `auth.session.in-url`, `http.websocket.token-in-url`, `http.content.card-security-code` |
| V14.3.1 | Authenticated data is cleared from client storage, such as the browser DOM, after the client or session is terminated | ✅ | `auth.session.storage-kept`: tokens left in localStorage or sessionStorage after signing out (signed-in scans) |

### V15 Secure Coding and Architecture

| ID | Requirement | Status | yawast |
|---|---|---|---|
| V15.1.1 | Application documentation defines risk based remediation time frames for 3rd party component versions with vulnerabilities and for… | ⛔ | documentation or process |
| V15.2.1 | Application only contains components which have not breached the documented update and remediation time frames | ✅ | `software.outdated`, `software.unsupported`, `js.vulnerable.*`, the app CVE checks |
| V15.3.1 | Application only returns the required subset of fields from a data object | 🟡 | `http.content.secret-field` (password hashes, salts, MFA and client secrets in API responses), `http.api.undocumented-field` (sensitive fields an OpenAPI response schema doesn't list), `auth.password-returned`; without a description, other excess fields not judged |

## Level 2

Requirements ASVS adds at L2; a level-2 application must also meet the levels below.

### V1 Encoding and Sanitization

| ID | Requirement | Status | yawast |
|---|---|---|---|
| V1.1.1 | Input is decoded or unescaped into a canonical form only once, it is only decoded when encoded data in that form is expected, and that… | ⛔ | internal implementation, not visible from outside; injection checks see the symptoms |
| V1.1.2 | Application performs output encoding and escaping either as a final step before being used by the interpreter for which it is intended… | ⛔ | internal implementation, not visible from outside; injection checks see the symptoms |
| V1.2.6 | Application protects against LDAP injection vulnerabilities, or that specific security controls to prevent LDAP injection have been… | ✅ | `inject.ldap` |
| V1.2.7 | Application is protected against XPath injection attacks by using query parameterization or precompiled queries | ✅ | `inject.xpath` |
| V1.2.8 | LaTeX processors are configured securely (such as not using the "--shell-escape" flag) and an allowlist of commands is used to prevent… | ❌ | LaTeX injection |
| V1.2.9 | Application escapes special characters in regular expressions (typically using a backslash) to prevent them from being misinterpreted as… | 🟡 | `inject.redos` sends regex metacharacters; no direct regex-injection check |
| V1.3.3 | Data being passed to a potentially dangerous context is sanitized beforehand to enforce safety measures, such as only allowing… | ⛔ | internal implementation, not visible from outside |
| V1.3.4 | User-supplied Scalable Vector Graphics (SVG) scriptable content is validated or sanitized to contain only tags and attributes (such as… | ✅ | `http.upload.active-content` (SVG served inline from the origin) |
| V1.3.5 | Application sanitizes or disables user-supplied scriptable or expression template language content, such as Markdown, CSS or XSL… | ✅ | `inject.xslt`, `inject.css.reflected`, `inject.ssi`, `inject.esi`, `inject.xss.stored` (Markdown and BBCode links to `javascript:` URLs, where a stored value shows as text) |
| V1.3.6 | Application protects against Server-side Request Forgery (SSRF) attacks, by validating untrusted data against an allowlist of protocols,… | ✅ | `inject.ssrf`, `inject.ssrf.cloud-metadata`, `inject.rfi` |
| V1.3.7 | Application protects against template injection attacks by not allowing templates to be built based on untrusted input | ✅ | `inject.ssti`, `inject.csti` |
| V1.3.8 | Application appropriately sanitizes untrusted input before use in Java Naming and Directory Interface (JNDI) queries and that JNDI is… | 🟡 | `app.log4j.cve-2021-44228` only |
| V1.3.9 | Application sanitizes content before it is sent to memcache to prevent injection attacks | ❌ | memcached command injection |
| V1.3.10 | Format strings which might resolve in an unexpected or malicious way when used are sanitized before being processed | ✅ | `inject.format-string`: printf directives and Python str.format fields evaluated, or format errors |
| V1.3.11 | Application sanitizes user input before passing to mail systems to protect against SMTP or IMAP injection | 🟡 | `inject.email-header` (SMTP headers); IMAP not tested |
| V1.4.1 | Application uses memory-safe string, safer memory copy and pointer arithmetic to detect or prevent stack, buffer, or heap overflows | ⛔ | internal implementation, not visible from outside (memory safety) |
| V1.4.2 | Sign, range, and input validation techniques are used to prevent integer overflows | ⛔ | internal implementation, not visible from outside |
| V1.4.3 | Dynamically allocated memory and resources are released, and that references or pointers to freed memory are removed or set to null to… | ⛔ | internal implementation, not visible from outside |
| V1.5.2 | Deserialization of untrusted data enforces safe input handling, such as using an allowlist of object types or restricting client-defined… | ✅ | `inject.deserialization`, `inject.deserialization.input`, `http.viewstate.*` |

### V2 Validation and Business Logic

| ID | Requirement | Status | yawast |
|---|---|---|---|
| V2.1.2 | Application's documentation defines how to validate the logical and contextual consistency of combined data items, such as checking that… | ⛔ | documentation or process |
| V2.1.3 | Expectations for business logic limits and validations are documented, including both per-user and globally across the application | ⛔ | documentation or process |
| V2.2.3 | Application ensures that combinations of related data items are reasonable according to the pre-defined rules | ⛔ | business rules |
| V2.3.2 | Business logic limits are implemented per the application's documentation to avoid business logic flaws being exploited | ⛔ | business rules |
| V2.3.3 | Transactions are being used at the business logic level such that either a business logic operation succeeds in its entirety or it is… | ⛔ | internal implementation, not visible from outside |
| V2.3.4 | Business logic level locking mechanisms are used to ensure that limited quantity resources (such as theater seats or delivery slots)… | 🟡 | racing requests on what yawast knows is limited: the sign-in lockout's count (`auth.lockout.race`) and a reset link's single use (`auth.password-reset.token-race`); the site's own limited resources need its business rules |
| V2.4.1 | Anti-automation controls are in place to protect against excessive calls to application functions that could lead to data exfiltration,… | 🟡 | `auth.lockout.missing`, `.race`, `.header-bypass` (sign-in), `auth.password-reset.no-rate-limit` (reset emails); no general rate-limit check, which would mean load |

### V3 Web Frontend Security

| ID | Requirement | Status | yawast |
|---|---|---|---|
| V3.3.2 | Each cookie's 'SameSite' attribute value is set according to the purpose of the cookie, to limit exposure to user interface redress… | ✅ | `http.cookies.samesite.missing`, `.samesite.none`, `.samesite.none-insecure` |
| V3.3.3 | Cookies have the '__Host-' prefix for the cookie name unless they are explicitly designed to be shared with other hosts | ✅ | `http.cookies.prefix-missing` and `.prefix-missing-other` suggest `__Host-` for cookies set for this host alone, `http.cookies.domain-broad` reports sharing |
| V3.3.4 | If the value of a cookie is not meant to be accessible to client-side scripts (such as a session token), the cookie must have the… | ✅ | `http.cookies.httponly.missing`, `auth.session.in-url` |
| V3.4.3 | HTTP responses include a Content-Security-Policy response header field which defines directives to ensure the browser only loads and… | ✅ | `http.headers.csp.missing`, `http.csp.*` |
| V3.4.4 | All HTTP responses contain an 'X-Content-Type-Options: nosniff' header field | ✅ | `http.headers.x-content-type-options.missing` |
| V3.4.5 | Application sets a referrer policy to prevent leakage of technically sensitive data to third-party services via the 'Referer' HTTP… | ✅ | `http.headers.referrer-policy.missing`, `http.content.referer-leak` |
| V3.4.6 | Web application uses the frame-ancestors directive of the Content-Security-Policy header field for every HTTP response to ensure that it… | ✅ | `http.headers.frame-ancestors.missing` (X-Frame-Options alone), `http.headers.x-frame-options.*` |
| V3.5.4 | Separate applications are hosted on different hostnames to leverage the restrictions provided by same-origin policy, including how… | ⛔ | architecture |
| V3.5.5 | Messages received by the postMessage interface are discarded if the origin of the message is not trusted, or if the syntax of the… | ✅ | `inject.xss.dom`, `inject.dom.*`: data from message handlers that never check the origin is a taint source, reported where it reaches a sink |
| V3.7.1 | Application only uses client-side technologies which are still supported and considered secure | ✅ | `http.content.obsolete-plugin` (Flash, Silverlight, Java applets, ActiveX in pages), `http.files.crossdomain-permissive` |
| V3.7.2 | Application will only automatically redirect the user to a different hostname or domain (which is not controlled by the application)… | ✅ | `inject.redirect.open`, `.open.form`, `.dom`, `auth.login.open-redirect` (the page signing in goes to) |

### V4 API and Web Service

| ID | Requirement | Status | yawast |
|---|---|---|---|
| V4.1.2 | Only user-facing endpoints (intended for manual web-browser access) automatically redirect from HTTP to HTTPS, while other services or… | ✅ | `http.https.no-redirect` (pages), `http.https.api-redirect` (API endpoints that redirect instead of refusing) |
| V4.1.3 | Any HTTP header field used by the application and set by an intermediary layer, such as a load balancer, a web proxy, or a… | ✅ | `http.client-ip.spoofable`, `http.host-header.*`, `http.forbidden.bypass`, `http.httpoxy` |
| V4.2.1 | All application components (including load balancers, firewalls, and application servers) determine boundaries of incoming HTTP messages… | ✅ | `http.smuggling`, `http.desync.*` |
| V4.3.1 | A query allowlist, depth limiting, amount limiting, or query cost analysis is used to prevent GraphQL or data layer expression Denial of… | 🟡 | `http.graphql.no-depth-limit` (a 13-level query answered, where introspection is on), `http.graphql.batching`; cost limits not tested |
| V4.3.2 | GraphQL introspection queries are disabled in the production environment unless the GraphQL API is meant to be used by other parties | ✅ | `http.graphql.introspection`, `.suggestions` |
| V4.4.2 | Verify that, during the initial HTTP WebSocket handshake, the Origin header field is checked against a list of origins allowed for the… | ✅ | `http.websocket.origin-not-checked`, `.cswsh` |
| V4.4.3 | Verify that, if the application's standard session management cannot be used, dedicated tokens are being used for this, which comply… | 🟡 | `auth.websocket.fake-credential` (a socket token never checked), `auth.websocket.unauthenticated`, `http.websocket.token-in-url`, `auth.session.websocket-after-sign-out`; tokens' expiry not tested |
| V4.4.4 | Dedicated WebSocket session management tokens are initially obtained or validated through the previously authenticated HTTPS session… | 🟡 | `auth.websocket.fake-credential`, `auth.websocket.unauthenticated` (a socket that takes a made-up token, or none); how tokens are obtained not observed |

### V5 File Handling

| ID | Requirement | Status | yawast |
|---|---|---|---|
| V5.1.1 | Documentation defines the permitted file types, expected file extensions, and maximum size (including unpacked size) for each upload feature | ⛔ | documentation or process |
| V5.2.3 | Application checks compressed files (e.g., zip, gz, docx, odt) against maximum allowed uncompressed size and against maximum number of… | ✅ | `http.upload.decompression-bomb` (`--level dangerous`): a 256 KB ZIP extracted to its full 256 MiB |
| V5.4.1 | Application validates or ignores user-submitted filenames, including in a JSON, JSONP, or URL parameter and specifies a filename in the… | 🟡 | `inject.content-disposition` (file names taken from the request, unencoded); downloads without a file name not reported |
| V5.4.2 | File names served (e.g., in HTTP response header fields or email attachments) are encoded or sanitized (e.g., following RFC 6266) to… | ✅ | `inject.content-disposition`: a file name in Content-Disposition a quote can end |
| V5.4.3 | Files obtained from untrusted sources are scanned by antivirus scanners to prevent serving of known malicious content | ✅ | `http.upload.no-malware-scan`, from the opt-in `http.upload-scan` check (the EICAR test file stored and served back) |

### V6 Authentication

| ID | Requirement | Status | yawast |
|---|---|---|---|
| V6.1.2 | A list of context-specific words is documented in order to prevent their use in passwords | ⛔ | documentation or process |
| V6.1.3 | Verify that, if the application includes multiple authentication pathways, these are all documented together with the security controls… | ⛔ | documentation or process |
| V6.2.9 | Passwords of at least 64 characters are permitted | ✅ | `auth.password-policy.max-length` |
| V6.2.10 | A user's password stays valid until it is discovered to be compromised or the user rotates it | ⛔ | needs time |
| V6.2.11 | Documented list of context specific words is used to prevent easy to guess passwords being created | ⛔ | documentation or process |
| V6.2.12 | Passwords submitted during account registration or password changes are checked against a set of breached passwords | 🟡 | `auth.password-policy.common`, `auth.password-change.common-accepted`: the most common breached passwords, at registration and on change; a full breached-password check (as Pwned Passwords does) isn't tried |
| V6.3.3 | Either a multi-factor authentication mechanism or a combination of single-factor authentication mechanisms, must be used in order to… | 🟡 | `auth.mfa.not-offered` (tentative, from the signed-in crawl); whether a second factor is required not tested |
| V6.3.4 | Verify that, if the application includes multiple authentication pathways, there are no undocumented pathways and that security controls… | 🟡 | `auth.mfa.other-way-in` (the password alone, or an emailed link, gets in where the sign-in page asks for a second factor); whether pathways are documented not tested |
| V6.4.3 | A secure process for resetting a forgotten password is implemented, that does not bypass any enabled multi-factor authentication mechanisms | ✅ | `auth.totp.bypass`, `auth.totp.reset-bypass` (with an inbox: a reset through the emailed link that signs in without the code, or turns the second factor off), `auth.mfa.trust-kept` (a remembered device after a reset) |
| V6.4.4 | If a multi-factor authentication factor is lost, evidence of identity proofing is performed at the same level as during enrollment | ⛔ | process |
| V6.5.1 | Lookup secrets, out-of-band authentication requests or codes, and time-based one-time passwords (TOTPs) are only successfully usable once | ✅ | `auth.totp.code-reuse`, `.recovery-reuse` (one after the other), `.code-race`, `.recovery-race` (sent by several sessions at once), `.old-recovery-codes`; `auth.email-code.reusable`, `.superseded` |
| V6.5.2 | Verify that, when being stored in the application's backend, lookup secrets with less than 112 bits of entropy (19 random alphanumeric… | ⛔ | storage |
| V6.5.3 | Lookup secrets, out-of-band authentication code, and time-based one-time password seeds, are generated using a Cryptographically Secure… | 🟡 | `auth.totp.weak-secret` |
| V6.5.4 | Lookup secrets and out-of-band authentication codes have a minimum of 20 bits of entropy (typically 4 random alphanumeric characters or… | ✅ | `auth.totp.weak-secret`, `auth.mfa.weak-code` (emailed sign-in codes, and recovery codes, under 20 bits) |
| V6.5.5 | Out-of-band authentication requests, codes, or tokens, as well as time-based one-time passwords (TOTPs) have a defined lifetime | 🟡 | `auth.totp.window`; how long an emailed code lasts not tested (it needs a long wait) |
| V6.6.1 | Authentication mechanisms using the Public Switched Telephone Network (PSTN) to deliver One-time Passwords (OTPs) via phone or SMS are… | ⛔ | process |
| V6.6.2 | Out-of-band authentication requests, codes, or tokens are bound to the original authentication request for which they were generated and… | 🟡 | with an inbox: `auth.email-code.not-bound`; codes sent by SMS or push not tested |
| V6.6.3 | A code based out-of-band authentication mechanism is protected against brute force attacks by using rate limiting | ✅ | `auth.email-code.no-limit` (wrong emailed codes at one prompt), `auth.totp.no-lockout`, `auth.mfa.limit-bypass` (codes sent at once, over several sign-ins, or with a made-up client address) |
| V6.8.1 | Verify that, if the application supports multiple identity providers (IdPs), the user's identity cannot be spoofed via another supported… | ⛔ | needs several identity providers |
| V6.8.2 | Presence and integrity of digital signatures on authentication assertions (for example on JWTs or SAML assertions) are always validated,… | ✅ | `http.jwt.signature-not-verified`, `.none-accepted`; `auth.saml.signature-not-verified`, `.untrusted-key`, `.signature-wrapping` |
| V6.8.3 | SAML assertions are uniquely processed and used only once within the validity period to prevent replay attacks | ✅ | `auth.saml.replay` |
| V6.8.4 | Verify that, if an application uses a separate Identity Provider (IdP) and expects specific authentication strength, methods, or… | ⛔ | IdP policy |

### V7 Session Management

| ID | Requirement | Status | yawast |
|---|---|---|---|
| V7.1.1 | User's session inactivity timeout and absolute maximum session lifetime are documented, are appropriate in combination with other… | ⛔ | documentation or process |
| V7.1.2 | Documentation defines how many concurrent (parallel) sessions are allowed for one account as well as the intended behaviors and actions… | ⛔ | documentation or process |
| V7.1.3 | All systems that create and manage user sessions as part of a federated identity management ecosystem (such as SSO systems) are… | ⛔ | documentation or process |
| V7.3.1 | There is an inactivity timeout such that re-authentication is enforced according to risk analysis and documented security decisions | ✅ | `auth.session.idle-timeout` (opt-in `auth.idle-timeout`, which waits out `--idle-timeout`), `http.cookies.session-long-lived`, `http.jwt.long-lived`, `http.jwt.no-expiry` |
| V7.3.2 | There is an absolute maximum session lifetime such that re-authentication is enforced according to risk analysis and documented security… | 🟡 | `http.cookies.session-long-lived` (over a month), `http.jwt.long-lived` (over a month), `http.jwt.no-expiry`; the server's own absolute limit needs a long wait |
| V7.4.3 | Application gives the option to terminate all other active sessions after a successful change or removal of any authentication factor… | ✅ | `auth.password-reset.sessions-kept`, `auth.password-change.sessions-kept` (another session kept after a change, with no offer to end it); `auth.mfa.sessions-kept` (a second factor turned on) |
| V7.4.4 | All pages that require authentication have easy and visible access to logout functionality | ✅ | `auth.session.no-sign-out` (tentative): no sign-out control on the signed-in pages yawast lands on, in the browser |
| V7.4.5 | Application administrators are able to terminate active sessions for an individual user or for all users | ✅ | with `register:`, an inbox, and an account with `role: admin`: `auth.admin.session-revoke-ineffective`, `auth.admin.no-session-revoke` (tentative); a control that ends everyone's sessions is noted, not pressed |
| V7.5.1 | Application requires full re-authentication before allowing modifications to sensitive account attributes which may affect… | 🟡 | `auth.email-change.no-reauth`, `auth.password-change.no-current`, `auth.totp.disable-without-reauth`, `auth.mfa.setup-no-reauth`, `auth.mfa.change-before-code`; phone number changes not tested |
| V7.5.2 | Users are able to view and (having authenticated again with at least one factor) terminate any or all currently active sessions | ✅ | `auth.session.no-session-list` (tentative, from the signed-in crawl); on the account the scan registers, its other sessions ended from the list (`auth.session.end-ineffective`), and without the password asked again (`auth.session.end-without-reauth`) |
| V7.6.1 | Session lifetime and termination between Relying Parties (RPs) and Identity Providers (IdPs) behave as documented, requiring… | ⛔ | federation |
| V7.6.2 | Creation of a session requires either the user's consent or an explicit action, preventing the creation of new application sessions… | ⛔ | federation |

### V8 Authorization

| ID | Requirement | Status | yawast |
|---|---|---|---|
| V8.1.2 | Authorization documentation defines rules for field-level access restrictions (both read and write) based on consumer permissions and… | ⛔ | documentation or process |
| V8.2.3 | Application ensures that field-level access is restricted to consumers with explicit permissions to specific fields to mitigate broken… | 🟡 | `auth.mass-assignment.privilege` (`--level dangerous`): a role or admin field set through the scan's own record; fields a response shows but shouldn't aren't judged |
| V8.4.1 | Multi-tenant applications use cross-tenant controls to ensure consumer operations will never affect tenants with which they do not have… | ⛔ | needs tenants |

### V9 Self-contained Tokens

| ID | Requirement | Status | yawast |
|---|---|---|---|
| V9.2.2 | Service receiving a token validates the token to be the correct type and is meant for the intended purpose before accepting the token's… | ⛔ | needs other token types |
| V9.2.3 | Service only accepts tokens which are intended for use with that service (audience) | ⛔ | needs tokens for another audience |
| V9.2.4 | Verify that, if a token issuer uses the same private key for issuing tokens to different audiences, the issued tokens contain an… | ⛔ | issuer design |

### V10 OAuth and OIDC

| ID | Requirement | Status | yawast |
|---|---|---|---|
| V10.1.1 | Tokens are only sent to components that strictly need them | ⛔ | architecture |
| V10.1.2 | Client only accepts values from the authorization server (such as the authorization code or ID Token) if these values result from an… | ✅ | `auth.oauth.code-injection`, `.state-unchecked` |
| V10.2.1 | Verify that, if the code flow is used, the OAuth client has protection against browser-based request forgery attacks, commonly known as… | ✅ | `auth.oauth.state-missing`, `.state-unchecked`, `.pkce-*` |
| V10.2.2 | Verify that, if the OAuth client can interact with more than one authorization server, it has a defense against mix-up attacks | ✅ | `auth.oauth.no-iss-parameter`: the site's provider doesn't name the issuer in responses (RFC 9207), which clients need against mix-up |
| V10.3.1 | Resource server only accepts access tokens that are intended for use with that service (audience) | ⛔ | needs tokens for another audience |
| V10.3.2 | Resource server enforces authorization decisions based on claims from the access token that define delegated authorization | ⛔ | needs delegated tokens |
| V10.3.3 | If an access control decision requires identifying a unique user from an access token (JWT or related token introspection response), the… | ⛔ | internal implementation, not visible from outside |
| V10.3.4 | Verify that, if the resource server requires specific authentication strength, methods, or recentness, it verifies that the presented… | ⛔ | internal implementation, not visible from outside |
| V10.4.6 | Verify that, if the code grant is used, the authorization server mitigates authorization code interception attacks by requiring proof… | ✅ | `auth.oauth.pkce-missing`, `.pkce-not-enforced`, `.pkce-plain` |
| V10.4.7 | If the authorization server supports unauthenticated dynamic client registration, it mitigates the risk of malicious client applications | ✅ | `auth.oauth.open-registration` |
| V10.4.8 | Refresh tokens have an absolute expiration, including if sliding refresh token expiration is applied | ⛔ | needs time |
| V10.4.9 | Refresh tokens and reference access tokens can be revoked by an authorized user using the authorization server user interface, to… | 🟡 | `auth.oauth.no-grant-revocation` (tentative: an authorization server whose signed-in pages show no authorized applications or tokens) |
| V10.4.10 | Confidential client is authenticated for client-to-authorized server backchannel requests such as token requests, pushed authorization… | ⛔ | confidential clients |
| V10.4.11 | Authorization server configuration only assigns the required scopes to the OAuth client | ⛔ | server configuration |
| V10.5.1 | Client (as the relying party) mitigates ID Token replay attacks | ⛔ | client-side |
| V10.5.2 | Client uniquely identifies the user from ID Token claims, usually the 'sub' claim, which cannot be reassigned to other users (for the… | ⛔ | client-side |
| V10.5.3 | Client rejects attempts by a malicious authorization server to impersonate another authorization server through authorization server… | ⛔ | client-side |
| V10.5.4 | Client validates that the ID Token is intended to be used for that client (audience) by checking that the 'aud' claim from the token is… | ⛔ | client-side |
| V10.5.5 | Verify that, when using OIDC back-channel logout, the relying party mitigates denial of service through forced logout and cross-JWT… | ⛔ | client-side |
| V10.6.1 | OpenID Provider only allows values 'code', 'ciba', 'id_token', or 'id_token code' for response mode | ✅ | `auth.oauth.implicit`: response types with token (any implicit flow, hybrid ones included) that a client asks for, or that the provider takes when asked (where its metadata offers them) |
| V10.6.2 | OpenID Provider mitigates denial of service through forced logout | ⛔ | needs a logout flow |
| V10.7.1 | Authorization server ensures that the user consents to each authorization request | ⛔ | UI |
| V10.7.2 | When the authorization server prompts for user consent, it presents sufficient and clear information about what is being consented to | ⛔ | UI |
| V10.7.3 | User can review, modify, and revoke consents which the user has granted through the authorization server | ⛔ | account feature |

### V11 Cryptography

| ID | Requirement | Status | yawast |
|---|---|---|---|
| V11.1.1 | There is a documented policy for management of cryptographic keys and a cryptographic key lifecycle that follows a key management… | ⛔ | documentation or process |
| V11.1.2 | A cryptographic inventory is performed, maintained, regularly updated, and includes all cryptographic keys, algorithms, and certificates… | ⛔ | documentation or process |
| V11.2.1 | Industry-validated implementations (including libraries and hardware-accelerated implementations) are used for cryptographic operations | ⛔ | internal implementation, not visible from outside |
| V11.2.2 | Application is designed with crypto agility such that random number, authenticated encryption, MAC, or hashing algorithms, key lengths,… | ⛔ | internal implementation, not visible from outside |
| V11.2.3 | All cryptographic primitives utilize a minimum of 128-bits of security based on the algorithm, key size, and configuration | 🟡 | TLS and SSH: `tls.cert.weak-key`, `tls.dh.weak`, `tls.ecdh.weak-group`, `ssh.hostkey.weak` |
| V11.3.3 | Encrypted data is protected against unauthorized modification preferably by using an approved authenticated encryption method or by… | 🟡 | `tls.cipher.no-aead`, `.integrity-only` |
| V11.4.2 | Passwords are stored using an approved, computationally intensive, key derivation function (also known as a "password hashing… | ⛔ | storage |
| V11.4.3 | Hash functions used in digital signatures, as part of data authentication or data integrity are collision resistant and have appropriate… | 🟡 | `tls.cert.signature-broken`, `.signature-weak` |
| V11.4.4 | Application uses approved key derivation functions with key stretching parameters when deriving secret keys from passwords | ⛔ | internal implementation, not visible from outside |
| V11.5.1 | All random numbers and strings which are intended to be non-guessable must be generated using a cryptographically secure pseudo-random… | ✅ | `auth.session.predictable`, `http.csrf.weak-token`, `auth.password-reset.weak-token`, `auth.activation.weak-token`: series of each, for counters, times, hashes of either, and too few bits |
| V11.6.1 | Only approved cryptographic algorithms and modes of operation are used for key generation and seeding, and digital signature generation… | 🟡 | `tls.cert.weak-key`, `.roca`, `.debian-weak-key`, `ssh.hostkey.*` |

### V12 Secure Communication

| ID | Requirement | Status | yawast |
|---|---|---|---|
| V12.1.2 | Only recommended cipher suites are enabled, with the strongest cipher suites set as preferred | ✅ | `tls.cipher.*` (incl. `.no-forward-secrecy`, `.client-order`) |
| V12.1.3 | Application validates that mTLS client certificates are trusted before using the certificate identity for authentication or authorization | ⛔ | needs client certificates |
| V12.3.1 | An encrypted protocol such as TLS is used for all inbound and outbound connections to and from the application, including monitoring… | 🟡 | `network.service.cleartext`, `mail.client.*`, `mail.smtp.no-starttls` |
| V12.3.2 | TLS clients validate certificates received before communicating with a TLS server | ⛔ | client side |
| V12.3.3 | TLS or another appropriate transport encryption mechanism used for all connectivity between internal, HTTP-based services within the… | ⛔ | internal |
| V12.3.4 | TLS connections between internal services use trusted certificates | ⛔ | internal |

### V13 Configuration

| ID | Requirement | Status | yawast |
|---|---|---|---|
| V13.1.1 | All communication needs for the application are documented | ⛔ | documentation or process |
| V13.2.1 | Communications between backend application components that don't support the application's standard user session mechanism, including… | ⛔ | internal |
| V13.2.2 | Communications between backend application components, including local or operating system services, APIs, middleware, and data layers,… | ⛔ | internal |
| V13.2.3 | If a credential has to be used for service authentication, the credential being used by the consumer is not a default credential (e.g.,… | ✅ | `auth.default-credentials` on sign-in forms, `app.tomcat.manager-password`, `network.service.no-auth` (with the port scan: Redis, Memcached, Elasticsearch, CouchDB without credentials, MySQL root with an empty password, PostgreSQL postgres with none or its name); MongoDB and message brokers not tried |
| V13.2.4 | An allowlist is used to define the external resources or systems with which the application is permitted to communicate (e.g., for… | ⛔ | internal |
| V13.2.5 | Web or application server is configured with an allowlist of resources or systems to which the server can send requests or load data or… | 🟡 | `inject.ssrf` shows outbound requests aren't restricted |
| V13.3.1 | A secrets management solution, such as a key vault, is used to securely create, store, control access to, and destroy backend secrets | ⛔ | internal |
| V13.3.2 | Access to secret assets adheres to the principle of least privilege | ⛔ | internal |
| V13.4.2 | Debug modes are disabled for all components in production environments to prevent exposure of debugging features and information leakage | ✅ | `app.debug-mode`, `http.debug.*`, `app.symfony.profiler`, `app.werkzeug.console`, `app.laravel.ignition`, `app.aspnet.debug` |
| V13.4.3 | Web servers do not expose directory listings to clients unless explicitly intended | ✅ | `http.files.directory-listing` |
| V13.4.4 | Using the HTTP TRACE method is not supported in production environments, to avoid potential information leakage | ✅ | `http.methods.trace` |
| V13.4.5 | Documentation (such as for internal APIs) and monitoring endpoints are not exposed unless explicitly intended | ✅ | `http.files.api-description`, `.metrics`, `.server-status`, `app.spring.actuator`, `http.graphql.ide` |

### V14 Data Protection

| ID | Requirement | Status | yawast |
|---|---|---|---|
| V14.1.1 | All sensitive data created and processed by the application has been identified and classified into protection levels | ⛔ | documentation or process |
| V14.1.2 | All sensitive data protection levels have a documented set of protection requirements | ⛔ | documentation or process |
| V14.2.2 | Application prevents sensitive data from being cached in server components, such as load balancers and application caches, or ensures… | ✅ | `http.cache.personal-served` (a signed-in page from a shared cache), `http.headers.cache-control.personal-cacheable`, `http.cache-deception` |
| V14.2.3 | Defined sensitive data is not sent to untrusted parties (e.g., user trackers) to prevent unwanted collection of data outside of the… | ✅ | `privacy.leak.*` |
| V14.2.4 | Controls around sensitive data related to encryption, integrity verification, retention, how the data is to be logged, access controls… | ⛔ | documentation or process |
| V14.3.2 | Application sets sufficient anti-caching HTTP response header fields (i.e., Cache-Control: no-store) so that sensitive data is not… | ✅ | `http.headers.cache-control.personal-cacheable`, `.cookie-cacheable` |
| V14.3.3 | Data stored in browser storage (such as localStorage, sessionStorage, IndexedDB, or cookies) does not contain sensitive data, with the… | 🟡 | `inject.dom.storage` (taint into storage), `auth.session.password-in-storage` (the password, signed in); ASVS allows session tokens there (`auth.session.token-in-storage` follows OWASP's stricter cheat sheet); personal data in storage not reported |

### V15 Secure Coding and Architecture

| ID | Requirement | Status | yawast |
|---|---|---|---|
| V15.1.2 | An inventory catalog, such as software bill of materials (SBOM), is maintained of all third-party libraries in use, including verifying… | ⛔ | documentation or process |
| V15.1.3 | Application documentation identifies functionality which is time-consuming or resource-demanding | ⛔ | documentation or process |
| V15.2.2 | Application has implemented defenses against loss of availability due to functionality which is time-consuming or resource-demanding,… | ⛔ | needs load |
| V15.2.3 | Production environment only includes functionality that is required for the application to function, and does not expose extraneous… | 🟡 | `http.content.default-page`, `app.tomcat.examples`, `app.struts.sample`, `app.admin-panel`, debug endpoints |
| V15.3.2 | Where the application backend makes calls to external URLs, it is configured to not follow redirects unless it is intended functionality | 🟡 | `inject.ssrf` (redirect-based payloads) |
| V15.3.3 | Application has countermeasures to protect against mass assignment attacks by limiting allowed fields per controller and action, e.g.,… | 🟡 | `auth.mass-assignment.field` (signed in, intrusive): a JSON update API on the scan's own record saves a field its page doesn't send; form posts not tested |
| V15.3.4 | All proxying and middleware components transfer the user's original IP address correctly using trusted data fields that cannot be… | ✅ | `http.client-ip.spoofable` |
| V15.3.5 | Application explicitly ensures that variables are of the correct type and performs strict equality and comparator operations | ✅ | `inject.type-confusion`: query and form parameters sent as arrays, and JSON fields as arrays of their value, reaching code that fails on them |
| V15.3.6 | JavaScript code is written in a way that prevents prototype pollution, for example, by using Set() or Map() instead of object literals | ✅ | `inject.prototype-pollution.client` (in the browser), `inject.prototype-pollution.server` (`--level dangerous`: a JSON body's `__proto__` reaching `Object.prototype`) |
| V15.3.7 | Application has defenses against HTTP parameter pollution attacks, particularly if the application framework makes no distinction about… | 🟡 | `inject.hpp.client`: input written into links and form actions without URL encoding; server-side pollution (a parameter added to the backend's own requests) not tested |

### V16 Security Logging and Error Handling

| ID | Requirement | Status | yawast |
|---|---|---|---|
| V16.1.1 | An inventory exists documenting the logging performed at each layer of the application's technology stack, what events are being logged,… | ⛔ | documentation or process |
| V16.2.1 | Each log entry includes necessary metadata (such as when, where, who, what) that would allow for a detailed investigation of the… | ⛔ | logs |
| V16.2.2 | Time sources for all logging components are synchronized, and that timestamps in security event metadata use UTC or include an explicit… | ⛔ | logs |
| V16.2.3 | Application only stores or broadcasts logs to the files and services that are documented in the log inventory | ⛔ | logs |
| V16.2.4 | Logs can be read and correlated by the log processor that is in use, preferably by using a common logging format | ⛔ | logs |
| V16.2.5 | When logging sensitive data, the application enforces logging based on the data's protection level | ⛔ | logs |
| V16.3.1 | All authentication operations are logged, including successful and unsuccessful attempts | ⛔ | logs |
| V16.3.2 | Failed authorization attempts are logged | ⛔ | logs |
| V16.3.3 | Application logs the security events that are defined in the documentation and also logs attempts to bypass the security controls, such… | ⛔ | logs |
| V16.3.4 | Application logs unexpected errors and security control failures such as backend TLS failures | ⛔ | logs |
| V16.4.1 | All logging components appropriately encode data to prevent log injection | ⛔ | logs |
| V16.4.2 | Logs are protected from unauthorized access and cannot be modified | ⛔ | logs |
| V16.4.3 | Logs are securely transmitted to a logically separate system for analysis, detection, alerting, and escalation | ⛔ | logs |
| V16.5.1 | A generic message is returned to the consumer when an unexpected or security-sensitive error occurs, ensuring no exposure of sensitive… | ✅ | `http.errors.detailed`, `app.debug-mode` |
| V16.5.2 | Application continues to operate securely when external resource access fails, for example, by using patterns such as circuit breakers… | ⛔ | needs failures |
| V16.5.3 | Application fails gracefully and securely, including when an exception occurs, preventing fail-open conditions such as processing a… | ⛔ | needs failures |

### V17 WebRTC

| ID | Requirement | Status | yawast |
|---|---|---|---|
| V17.1.1 | Traversal Using Relays around NAT (TURN) service only allows access to IP addresses that are not reserved for special purposes (e.g.,… | ❌ | TURN relays to reserved addresses |
| V17.2.1 | Key for the Datagram Transport Layer Security (DTLS) certificate is managed and protected based on the documented policy for management… | ⛔ | documentation or process |
| V17.2.2 | Media server is configured to use and support approved Datagram Transport Layer Security (DTLS) cipher suites and a secure protection… | ❌ | media server DTLS cipher suites |
| V17.2.3 | Secure Real-time Transport Protocol (SRTP) authentication is checked at the media server to prevent Real-time Transport Protocol (RTP)… | ⛔ | needs media streams |
| V17.2.4 | Media server is able to continue processing incoming media traffic when encountering malformed Secure Real-time Transport Protocol… | ⛔ | needs malformed media |
| V17.3.1 | Signaling server is able to continue processing legitimate incoming signaling messages during a flood attack | ⛔ | flood |
| V17.3.2 | Signaling server is able to continue processing legitimate signaling messages when encountering malformed signaling message that could… | ⛔ | needs malformed signaling |

## Level 3

Requirements ASVS adds at L3; a level-3 application must also meet the levels below.

### V1 Encoding and Sanitization

| ID | Requirement | Status | yawast |
|---|---|---|---|
| V1.2.10 | Application is protected against CSV and Formula Injection | ✅ | `inject.csv` (a value stored through the site, written by a CSV export as a formula; needs an export the crawl finds) |
| V1.3.12 | Regular expressions are free from elements causing exponential backtracking, and ensure untrusted input is sanitized to mitigate ReDoS… | ✅ | `inject.redos` (timing, single requests) |
| V1.5.3 | Different parsers used in the application for the same data type (e.g., JSON parsers, XML parsers, URL parsers), perform parsing in a… | 🟡 | parser differentials in `http.smuggling`, `http.desync.*`, `http.cache-deception`, `http.alias-traversal` |

### V2 Validation and Business Logic

| ID | Requirement | Status | yawast |
|---|---|---|---|
| V2.3.5 | High-value business logic flows require multi-user approval to prevent unauthorized or accidental actions | ⛔ | business process |
| V2.4.2 | Business logic flows require realistic human timing, preventing excessively rapid transaction submissions | ⛔ | needs bursts of transactions |

### V3 Web Frontend Security

| ID | Requirement | Status | yawast |
|---|---|---|---|
| V3.1.1 | Application documentation states the expected security features that browsers using the application must support (such as HTTPS, HTTP… | ⛔ | documentation or process |
| V3.2.3 | Application avoids DOM clobbering when using client-side JavaScript by employing explicit variable declarations, performing strict type… | ✅ | `inject.dom.clobbering` (static analysis, tentative): a global read with a fallback (window.config || {}) reaching a sink |
| V3.3.5 | When the application writes a cookie, the cookie name and value length combined are not over 4096 bytes | ✅ | `http.cookies.too-large` |
| V3.4.7 | Content-Security-Policy header field specifies a location to report violations | ✅ | `http.csp.no-reporting` |
| V3.4.8 | All HTTP responses that initiate a document rendering (such as responses with Content-Type text/html), include the… | ✅ | `http.headers.coop.unsafe-none`, `http.headers.cross-origin-isolation.*` |
| V3.5.6 | JSONP functionality is not enabled anywhere across the application to avoid Cross-Site Script Inclusion (XSSI) attacks | ✅ | `http.jsonp.arbitrary`, `.callback` |
| V3.5.7 | Data requiring authorization is not included in script resource responses, like JavaScript files, to prevent Cross-Site Script Inclusion… | ✅ | `auth.xssi`: a script naming the signed-in account with the session and not without it (signed-in scans) |
| V3.5.8 | Authenticated resources (such as images, videos, scripts, and other documents) can be loaded or embedded on behalf of the user only when… | 🟡 | `http.headers.cross-origin-isolation.missing` (CORP); Sec-Fetch-* enforcement not tested |
| V3.6.1 | Client-side assets, such as JavaScript libraries, CSS, or web fonts, are only hosted externally (e.g., on a Content Delivery Network) if… | ✅ | `http.content.sri-missing`, `http.payment.script-integrity` |
| V3.7.3 | Application shows a notification when the user is being redirected to a URL outside of the application's control, with an option to… | 🟡 | `http.redirect.no-exit-warning`: the site's own links that lead off-site through it (`/out?url=`), opened once each |
| V3.7.4 | Application's top-level domain (e.g., site.tld) is added to the public preload list for HTTP Strict Transport Security (HSTS) | ✅ | `http.hsts.not-preloaded`, from the opt-in `http.hsts.preload` check (it asks hstspreload.org) |
| V3.7.5 | Application behaves as documented (such as warning the user or blocking access) if the browser used to access the application does not… | ⛔ | documentation or process |

### V4 API and Web Service

| ID | Requirement | Status | yawast |
|---|---|---|---|
| V4.1.4 | Only HTTP methods that are explicitly supported by the application or its API (including OPTIONS during preflight requests) can be used… | ✅ | `http.methods.arbitrary` (a made-up method answered as GET), `.risky-allowed`, `.trace`, `.webdav`, `.put-writable` |
| V4.1.5 | Per-message digital signatures are used to provide additional assurance on top of transport protections for requests or transactions… | ⛔ | design |
| V4.2.2 | When generating HTTP messages, the Content-Length header field does not conflict with the length of the content as determined by the… | ✅ | `http.smuggling` |
| V4.2.3 | Application does not send nor accept HTTP/2 or HTTP/3 messages with connection-specific header fields such as Transfer-Encoding to… | ✅ | `http.http2.connection-header` (taken in requests), `http.http2.connection-header-sent` (in responses); transfer-encoding isn't sent, as it could smuggle a request behind a downgrading front end |
| V4.2.4 | Application only accepts HTTP/2 and HTTP/3 requests where the header fields and values do not contain any CR (\r), LF (\n), or CRLF… | ✅ | `http.http2.crlf-header`: a line break and a harmless header in an HTTP/2 header value, taken |
| V4.2.5 | Verify that, if the application (backend or frontend) builds and sends requests, it uses validation, sanitization, or other mechanisms… | 🟡 | `inject.ssrf`, `inject.crlf` |

### V5 File Handling

| ID | Requirement | Status | yawast |
|---|---|---|---|
| V5.2.4 | A file size quota and maximum number of files per user are enforced to ensure that a single user cannot fill up the storage with too… | ⛔ | quotas need many uploads |
| V5.2.5 | Application does not allow uploading compressed files containing symlinks unless this is specifically required (in which case it will be… | ✅ | `http.upload.archive-symlink` (`--level dangerous`): a ZIP's symbolic link to /etc/passwd kept and followed |
| V5.2.6 | Application rejects uploaded images with a pixel size larger than the maximum allowed, to prevent pixel flood attacks | ✅ | `http.upload.pixel-flood` (`--level dangerous`): a 30,000x30,000-pixel PNG stored and served back |
| V5.3.3 | Server-side file processing, such as file decompression, ignores user-provided path information to prevent vulnerabilities such as zip slip | ✅ | `http.upload.zip-slip` (`--level dangerous`): a ZIP entry named ../ written above the extraction directory |

### V6 Authentication

| ID | Requirement | Status | yawast |
|---|---|---|---|
| V6.3.5 | Users are notified of suspicious authentication attempts (successful or unsuccessful) | ⛔ | notifications |
| V6.3.6 | Email is not used as either a single-factor or multi-factor authentication mechanism | ✅ | `auth.email-factor`: the scan's account signs in by an emailed link or code, alone or after the password (with an inbox) |
| V6.3.7 | Users are notified after updates to authentication details, such as credential resets or modification of the username or email address | ✅ | with an inbox: `auth.password-reset.no-notification` (after a reset), `auth.email-change.no-notification` (an address change on an account the scan made); a username change not tested |
| V6.3.8 | Valid users cannot be deduced from failed authentication challenges, such as by basing on error messages, HTTP response codes, or… | ✅ | `auth.user-enum.response`, `.timing`, `.registration` (the sign-up form), `app.wordpress.user-enum`, `ssh.openssh.user-enumeration` |
| V6.4.5 | Renewal instructions for authentication mechanisms which expire are sent with enough time to be carried out before the old… | ⛔ | process |
| V6.4.6 | Administrative users can initiate the password reset process for the user, but that this does not allow them to change or choose the… | ✅ | with an account with `role: admin`: `auth.admin.sets-user-password` (the administration's page for a user the scan made) |
| V6.5.6 | Any authentication factor (including physical devices) can be revoked in case of theft or other loss | ⛔ | process |
| V6.5.7 | Biometric authentication mechanisms are only used as secondary factors together with either something you have or something you know | ⛔ | design |
| V6.5.8 | Time-based one-time passwords (TOTPs) are checked based on a time source from a trusted service and not from an untrusted or client… | ⛔ | internal implementation, not visible from outside |
| V6.6.4 | Verify that, where push notifications are used for multi-factor authentication, rate limiting is used to prevent push bombing attacks | ⛔ | push MFA |
| V6.7.1 | Certificates used to verify cryptographic authentication assertions are stored in a way protects them from modification | ⛔ | storage |
| V6.7.2 | Challenge nonce is at least 64 bits in length, and statistically unique or unique over the lifetime of the cryptographic device | ⛔ | internal implementation, not visible from outside |

### V7 Session Management

| ID | Requirement | Status | yawast |
|---|---|---|---|
| V7.5.3 | Application requires further authentication with at least one factor or secondary verification before performing highly sensitive… | ⛔ | business rules |

### V8 Authorization

| ID | Requirement | Status | yawast |
|---|---|---|---|
| V8.1.3 | Application's documentation defines the environmental and contextual attributes (including but not limited to, time of day, user… | ⛔ | documentation or process |
| V8.1.4 | Authentication and authorization documentation defines how environmental and contextual factors are used in decision-making, in addition… | ⛔ | documentation or process |
| V8.2.4 | Adaptive security controls based on a consumer's environmental and contextual attributes (such as time of day, location, IP address, or… | ⛔ | adaptive controls |
| V8.3.2 | Changes to values on which authorization decisions are made are applied immediately | ⛔ | needs role changes |
| V8.3.3 | Access to an object is based on the originating subject's (e.g | ⛔ | architecture |
| V8.4.2 | Access to administrative interfaces incorporates multiple layers of security, including continuous consumer identity verification,… | ⛔ | architecture |

### V10 OAuth and OIDC

| ID | Requirement | Status | yawast |
|---|---|---|---|
| V10.2.3 | OAuth client only requests the required scopes (or other authorization parameters) in requests to the authorization server | ⛔ | needs the needed scopes |
| V10.3.5 | Resource server prevents the use of stolen access tokens or replay of access tokens (from unauthorized parties) by requiring… | ✅ | `auth.oauth.no-sender-constrained-tokens` (no DPoP or mTLS-bound tokens in the site's provider's metadata) |
| V10.4.12 | For a given client, the authorization server only allows the 'response_mode' value that this client needs to use | ⛔ | per-client configuration |
| V10.4.13 | Grant type 'code' is always used together with pushed authorization requests (PAR) | ✅ | `auth.oauth.par-not-required` |
| V10.4.14 | Authorization server issues only sender-constrained (Proof-of-Possession) access tokens, either with certificate-bound access tokens… | ✅ | `auth.oauth.no-sender-constrained-tokens` |
| V10.4.15 | Verify that, for a server-side client (which is not executed on the end-user device), the authorization server ensures that the… | ⛔ | internal implementation, not visible from outside |
| V10.4.16 | Client is confidential and the authorization server requires the use of strong client authentication methods (based on public-key… | ✅ | `auth.oauth.client-auth-shared-secret` |

### V11 Cryptography

| ID | Requirement | Status | yawast |
|---|---|---|---|
| V11.1.3 | Cryptographic discovery mechanisms are employed to identify all instances of cryptography in the system, including encryption, hashing,… | ⛔ | documentation or process |
| V11.1.4 | A cryptographic inventory is maintained | ⛔ | documentation or process |
| V11.2.4 | All cryptographic operations are constant-time, with no 'short-circuit' operations in comparisons, calculations, or returns, to avoid… | ⛔ | internal implementation, not visible from outside |
| V11.2.5 | All cryptographic modules fail securely, and errors are handled in a way that does not enable vulnerabilities, such as Padding Oracle… | 🟡 | `tls.cbc.padding-oracle`, `tls.robot`; application padding oracles not tested |
| V11.3.4 | Nonces, initialization vectors, and other single-use numbers are not used for more than one encryption key and data-element pair | ⛔ | internal implementation, not visible from outside |
| V11.3.5 | Any combination of an encryption algorithm and a MAC algorithm is operating in encrypt-then-MAC mode | 🟡 | `ssh.mac.*` (etm), `tls.cipher.cbc` |
| V11.5.2 | Random number generation mechanism in use is designed to work securely, even under heavy demand | ⛔ | needs load |
| V11.6.2 | Approved cryptographic algorithms are used for key exchange (such as Diffie-Hellman) with a focus on ensuring that key exchange… | ✅ | `tls.dh.*`, `tls.ecdh.*`, `tls.kx.no-post-quantum`, `ssh.kex.*` |
| V11.7.1 | Full memory encryption is in use that protects sensitive data while it is in use, preventing access by unauthorized users or processes | ⛔ | internal implementation, not visible from outside |
| V11.7.2 | Data minimization ensures the minimal amount of data is exposed during processing, and ensure that data is encrypted immediately after… | ⛔ | internal implementation, not visible from outside |

### V12 Secure Communication

| ID | Requirement | Status | yawast |
|---|---|---|---|
| V12.1.4 | Proper certification revocation, such as Online Certificate Status Protocol (OCSP) Stapling, is enabled and configured | ✅ | `tls.ocsp.no-stapling`, `tls.cert.no-revocation-info`, `.revoked` |
| V12.1.5 | Encrypted Client Hello (ECH) is enabled in the application's TLS settings to prevent exposure of sensitive metadata, such as the Server… | ✅ | `dns.ech.missing` (no ech in the host's HTTPS record) |
| V12.3.5 | Services communicating internally within a system (intra-service communications) use strong authentication to ensure that each endpoint… | ⛔ | internal |

### V13 Configuration

| ID | Requirement | Status | yawast |
|---|---|---|---|
| V13.1.2 | For each service the application uses, the documentation defines the maximum number of concurrent connections (e.g., connection pool… | ⛔ | documentation or process |
| V13.1.3 | Application documentation defines resource‑management strategies for every external system or service it uses (e.g., databases, file… | ⛔ | documentation or process |
| V13.1.4 | Application's documentation defines the secrets that are critical for the security of the application and a schedule for rotating them,… | ⛔ | documentation or process |
| V13.2.6 | Where the application connects to separate services, it follows the documented configuration for each connection, such as maximum… | ⛔ | internal |
| V13.3.3 | All cryptographic operations are performed using an isolated security module (such as a vault or hardware security module) to securely… | ⛔ | internal |
| V13.3.4 | Secrets are configured to expire and be rotated based on the application's documentation | ⛔ | internal |
| V13.4.6 | Application does not expose detailed version information of backend components | ✅ | `http.headers.*.version-disclosure`, `http.errors.version-disclosure`, `http.headers.x-powered-by.disclosure` |
| V13.4.7 | Web tier is configured to only serve files with specific file extensions to prevent unintentional information, configuration, and source… | 🟡 | `http.files.backup*`, `.config`, `.env`, `.ide-config`, `.web-inf` |

### V14 Data Protection

| ID | Requirement | Status | yawast |
|---|---|---|---|
| V14.2.5 | Caching mechanisms are configured to only cache responses which have the expected content type for that resource and do not contain… | ✅ | `http.cache-deception`, `http.cache-poisoning` |
| V14.2.6 | Application only returns the minimum required sensitive data for the application's functionality | 🟡 | `http.content.secret-field`, `http.api.undocumented-field`, `auth.password-returned` |
| V14.2.7 | Sensitive information is subject to data retention classification, ensuring that outdated or unnecessary data is deleted automatically,… | ⛔ | retention |
| V14.2.8 | Sensitive information is removed from the metadata of user-submitted files unless storage is consented to by the user | ✅ | `http.upload.metadata-kept`: an uploaded JPEG served back with its EXIF |

### V15 Secure Coding and Architecture

| ID | Requirement | Status | yawast |
|---|---|---|---|
| V15.1.4 | Application documentation highlights third-party libraries which are considered to be "risky components" | ⛔ | documentation or process |
| V15.1.5 | Application documentation highlights parts of the application where "dangerous functionality" is being used | ⛔ | documentation or process |
| V15.2.4 | Third-party components and all of their transitive dependencies are included from the expected repository, whether internally owned or… | ⛔ | build pipeline |
| V15.2.5 | Application implements additional protections around parts of the application which are documented as containing "dangerous… | ⛔ | documentation or process |
| V15.4.1 | Shared objects in multi-threaded code (such as caches, files, or in-memory objects accessed by multiple threads) are accessed safely by… | ⛔ | needs races |
| V15.4.2 | Checks on a resource's state, such as its existence or permissions, and the actions that depend on them are performed as a single atomic… | ⛔ | needs races |
| V15.4.3 | Locks are used consistently to avoid threads getting stuck, whether by waiting on each other or retrying endlessly, and that locking… | ⛔ | needs races |
| V15.4.4 | Resource allocation policies prevent thread starvation by ensuring fair access to resources, such as by leveraging thread pools,… | ⛔ | needs load |

### V16 Security Logging and Error Handling

| ID | Requirement | Status | yawast |
|---|---|---|---|
| V16.5.4 | A "last resort" error handler is defined which will catch all unhandled exceptions | ⛔ | internal implementation, not visible from outside |

### V17 WebRTC

| ID | Requirement | Status | yawast |
|---|---|---|---|
| V17.1.2 | Traversal Using Relays around NAT (TURN) service is not susceptible to resource exhaustion when legitimate users attempt to open a large… | ⛔ | resource exhaustion |
| V17.2.5 | Media server is able to continue processing incoming media traffic during a flood of Secure Real-time Transport Protocol (SRTP) packets… | ⛔ | flood |
| V17.2.6 | Media server is not susceptible to the "ClientHello" Race Condition vulnerability in Datagram Transport Layer Security (DTLS) by… | ⛔ | race |
| V17.2.7 | Any audio or video recording mechanisms associated with the media server are able to continue processing incoming media traffic during a… | ⛔ | flood |
| V17.2.8 | Datagram Transport Layer Security (DTLS) certificate is checked against the Session Description Protocol (SDP) fingerprint attribute,… | ⛔ | needs a call |
