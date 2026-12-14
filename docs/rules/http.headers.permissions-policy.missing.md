---
layout: doc
title: "Permissions-Policy Missing"
permalink: /rules/http.headers.permissions-policy.missing/
section: reference
rule: http.headers.permissions-policy.missing
description: "Pages do not send a Permissions-Policy restricting powerful browser features (camera, microphone, geolocation, ...) for the page and any embedded content."
---
<!-- Generated from the rule catalog by scripts/update-site-data.sh; edit internal/rules/catalog instead. -->
{% raw %}
<p class="rule-meta"><code>http.headers.permissions-policy.missing</code> <span class="badge sev-info">info</span> <a class="badge" href="https://cwe.mitre.org/data/definitions/693.html">CWE-693</a></p>

## What it means

Pages do not send a Permissions-Policy restricting powerful browser features (camera, microphone, geolocation, ...) for the page and any embedded content.

## How to fix it

Send a Permissions-Policy disabling features the site does not use.

## How yawast finds it

The [`http.headers`](/checks/#http.headers) check (Response headers): Checks for missing security headers (HSTS, including a weak max-age, X-Frame-Options, X-Content-Type-Options, Referrer-Policy, Permissions-Policy, Cross-Origin-Opener-Policy and -Resource-Policy), values browsers don't recognize, obsolete headers, and headers that disclose technology. Content-Security-Policy has its own check (http.csp). It runs at the passive level.

## References

- [CWE-693](https://cwe.mitre.org/data/definitions/693.html)

## Related findings

- [Cross-Origin-Opener-Policy Set to unsafe-none](/rules/http.headers.coop.unsafe-none/) (`http.headers.coop.unsafe-none`)
- [Cross-Origin Isolation Header Not Recognized](/rules/http.headers.cross-origin-isolation.invalid/) (`http.headers.cross-origin-isolation.invalid`)
- [Cross-Origin Isolation Headers Missing](/rules/http.headers.cross-origin-isolation.missing/) (`http.headers.cross-origin-isolation.missing`)
- [Framing Blocked Only by X-Frame-Options](/rules/http.headers.frame-ancestors.missing/) (`http.headers.frame-ancestors.missing`)
- [Strict-Transport-Security Header Missing](/rules/http.headers.hsts.missing/) (`http.headers.hsts.missing`)
- [Strict-Transport-Security Below a Full Policy](/rules/http.headers.hsts.partial/) (`http.headers.hsts.partial`)
- [Strict-Transport-Security Header Weak](/rules/http.headers.hsts.weak/) (`http.headers.hsts.weak`)
- [Referrer-Policy Missing](/rules/http.headers.referrer-policy.missing/) (`http.headers.referrer-policy.missing`)
- [Server Version Disclosure](/rules/http.headers.server.version-disclosure/) (`http.headers.server.version-disclosure`)
- [Proxy Disclosure via Via Header](/rules/http.headers.via.disclosure/) (`http.headers.via.disclosure`)
- [ASP.NET Version Disclosure](/rules/http.headers.x-aspnet-version.disclosure/) (`http.headers.x-aspnet-version.disclosure`)
- [ASP.NET MVC Version Disclosure](/rules/http.headers.x-aspnetmvc-version.disclosure/) (`http.headers.x-aspnetmvc-version.disclosure`)
- [Backend Server Disclosure via X-Backend-Server](/rules/http.headers.x-backend-server.disclosure/) (`http.headers.x-backend-server.disclosure`)
- [X-Content-Type-Options Missing](/rules/http.headers.x-content-type-options.missing/) (`http.headers.x-content-type-options.missing`)
- [Obsolete X-Frame-Options ALLOW-FROM](/rules/http.headers.x-frame-options.allow-from/) (`http.headers.x-frame-options.allow-from`)
- [Invalid X-Frame-Options](/rules/http.headers.x-frame-options.invalid/) (`http.headers.x-frame-options.invalid`)
- [Clickjacking Protection Missing](/rules/http.headers.x-frame-options.missing/) (`http.headers.x-frame-options.missing`)
- [X-Pingback Header Present](/rules/http.headers.x-pingback.disclosure/) (`http.headers.x-pingback.disclosure`)
- [Technology Disclosure via X-Powered-By](/rules/http.headers.x-powered-by.disclosure/) (`http.headers.x-powered-by.disclosure`)
- [X-Runtime Header Present](/rules/http.headers.x-runtime.disclosure/) (`http.headers.x-runtime.disclosure`)
- [Deprecated X-XSS-Protection Header](/rules/http.headers.x-xss-protection.deprecated/) (`http.headers.x-xss-protection.deprecated`)

[All rules](/rules/) · [Suppressing a finding](/ci/#accepting-findings-ignore-rules)
{% endraw %}
