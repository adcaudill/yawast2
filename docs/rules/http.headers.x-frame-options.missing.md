---
layout: doc
title: "Clickjacking Protection Missing"
permalink: /rules/http.headers.x-frame-options.missing/
section: reference
rule: http.headers.x-frame-options.missing
description: "Pages do not send X-Frame-Options or a Content-Security-Policy frame-ancestors directive, so other sites can embed them in frames for clickjacking attacks."
---
<!-- Generated from the rule catalog by scripts/update-site-data.sh; edit internal/rules/catalog instead. -->
{% raw %}
<p class="rule-meta"><code>http.headers.x-frame-options.missing</code> <span class="badge sev-low">low</span> <a class="badge" href="https://cwe.mitre.org/data/definitions/1021.html">CWE-1021</a></p>

## What it means

Pages do not send X-Frame-Options or a Content-Security-Policy frame-ancestors directive, so other sites can embed them in frames for clickjacking attacks.

## Impact

Another site can load your pages in a hidden frame and trick users into clicking buttons on them (clickjacking): changing settings, confirming payments, or granting permissions while they think they're using the other site.

## How it works

Pages that may not be framed should say so, with `X-Frame-Options` or the
Content-Security-Policy `frame-ancestors` directive, which supersedes it.

## How to fix it

```text
Content-Security-Policy: frame-ancestors 'none'
X-Frame-Options: DENY
```

Use `frame-ancestors 'self'` (and `X-Frame-Options: SAMEORIGIN`) if your own
pages frame each other, or list the origins that may frame you. Sending both
headers covers older browsers.

## How yawast finds it

The [`http.headers`](/checks/#http.headers) check (Response headers): Checks for missing security headers (HSTS, including a weak max-age, X-Frame-Options, X-Content-Type-Options, Referrer-Policy, Permissions-Policy, Cross-Origin-Opener-Policy and -Resource-Policy), values browsers don't recognize, obsolete headers, and headers that disclose technology. Content-Security-Policy has its own check (http.csp). It runs at the passive level.

## References

- [OWASP - Clickjacking Defense Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Clickjacking_Defense_Cheat_Sheet.html)
- [CWE-1021](https://cwe.mitre.org/data/definitions/1021.html)

## Related findings

- [Cross-Origin-Opener-Policy Set to unsafe-none](/rules/http.headers.coop.unsafe-none/) (`http.headers.coop.unsafe-none`)
- [Cross-Origin Isolation Header Not Recognized](/rules/http.headers.cross-origin-isolation.invalid/) (`http.headers.cross-origin-isolation.invalid`)
- [Cross-Origin Isolation Headers Missing](/rules/http.headers.cross-origin-isolation.missing/) (`http.headers.cross-origin-isolation.missing`)
- [Framing Blocked Only by X-Frame-Options](/rules/http.headers.frame-ancestors.missing/) (`http.headers.frame-ancestors.missing`)
- [Strict-Transport-Security Header Missing](/rules/http.headers.hsts.missing/) (`http.headers.hsts.missing`)
- [Strict-Transport-Security Below a Full Policy](/rules/http.headers.hsts.partial/) (`http.headers.hsts.partial`)
- [Strict-Transport-Security Header Weak](/rules/http.headers.hsts.weak/) (`http.headers.hsts.weak`)
- [Permissions-Policy Missing](/rules/http.headers.permissions-policy.missing/) (`http.headers.permissions-policy.missing`)
- [Referrer-Policy Missing](/rules/http.headers.referrer-policy.missing/) (`http.headers.referrer-policy.missing`)
- [Server Version Disclosure](/rules/http.headers.server.version-disclosure/) (`http.headers.server.version-disclosure`)
- [Proxy Disclosure via Via Header](/rules/http.headers.via.disclosure/) (`http.headers.via.disclosure`)
- [ASP.NET Version Disclosure](/rules/http.headers.x-aspnet-version.disclosure/) (`http.headers.x-aspnet-version.disclosure`)
- [ASP.NET MVC Version Disclosure](/rules/http.headers.x-aspnetmvc-version.disclosure/) (`http.headers.x-aspnetmvc-version.disclosure`)
- [Backend Server Disclosure via X-Backend-Server](/rules/http.headers.x-backend-server.disclosure/) (`http.headers.x-backend-server.disclosure`)
- [X-Content-Type-Options Missing](/rules/http.headers.x-content-type-options.missing/) (`http.headers.x-content-type-options.missing`)
- [Obsolete X-Frame-Options ALLOW-FROM](/rules/http.headers.x-frame-options.allow-from/) (`http.headers.x-frame-options.allow-from`)
- [Invalid X-Frame-Options](/rules/http.headers.x-frame-options.invalid/) (`http.headers.x-frame-options.invalid`)
- [X-Pingback Header Present](/rules/http.headers.x-pingback.disclosure/) (`http.headers.x-pingback.disclosure`)
- [Technology Disclosure via X-Powered-By](/rules/http.headers.x-powered-by.disclosure/) (`http.headers.x-powered-by.disclosure`)
- [X-Runtime Header Present](/rules/http.headers.x-runtime.disclosure/) (`http.headers.x-runtime.disclosure`)
- [Deprecated X-XSS-Protection Header](/rules/http.headers.x-xss-protection.deprecated/) (`http.headers.x-xss-protection.deprecated`)

[All rules](/rules/) · [Suppressing a finding](/ci/#accepting-findings-ignore-rules)
{% endraw %}
