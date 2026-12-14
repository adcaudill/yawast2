---
layout: doc
title: "Invalid X-Frame-Options"
permalink: /rules/http.headers.x-frame-options.invalid/
section: reference
rule: http.headers.x-frame-options.invalid
description: "The page's X-Frame-Options header has a value browsers don't enforce (ALLOWALL, which some frameworks send, conflicting values, or a typo), and no Content-Security-Policy frame-ancestors directive, so the page can be framed by any site (clickjacking)."
---
<!-- Generated from the rule catalog by scripts/update-site-data.sh; edit internal/rules/catalog instead. -->
{% raw %}
<p class="rule-meta"><code>http.headers.x-frame-options.invalid</code> <span class="badge sev-low">low</span> <a class="badge" href="https://cwe.mitre.org/data/definitions/1021.html">CWE-1021</a></p>

## What it means

The page's X-Frame-Options header has a value browsers don't enforce (ALLOWALL, which some frameworks send, conflicting values, or a typo), and no Content-Security-Policy frame-ancestors directive, so the page can be framed by any site (clickjacking).

## How to fix it

Send X-Frame-Options DENY or SAMEORIGIN, or, better, Content-Security-Policy frame-ancestors.

## How yawast finds it

The [`http.headers`](/checks/#http.headers) check (Response headers): Checks for missing security headers (HSTS, including a weak max-age, X-Frame-Options, X-Content-Type-Options, Referrer-Policy, Permissions-Policy, Cross-Origin-Opener-Policy and -Resource-Policy), values browsers don't recognize, obsolete headers, and headers that disclose technology. Content-Security-Policy has its own check (http.csp). It runs at the passive level.

## References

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
- [Clickjacking Protection Missing](/rules/http.headers.x-frame-options.missing/) (`http.headers.x-frame-options.missing`)
- [X-Pingback Header Present](/rules/http.headers.x-pingback.disclosure/) (`http.headers.x-pingback.disclosure`)
- [Technology Disclosure via X-Powered-By](/rules/http.headers.x-powered-by.disclosure/) (`http.headers.x-powered-by.disclosure`)
- [X-Runtime Header Present](/rules/http.headers.x-runtime.disclosure/) (`http.headers.x-runtime.disclosure`)
- [Deprecated X-XSS-Protection Header](/rules/http.headers.x-xss-protection.deprecated/) (`http.headers.x-xss-protection.deprecated`)

[All rules](/rules/) · [Suppressing a finding](/ci/#accepting-findings-ignore-rules)
{% endraw %}
