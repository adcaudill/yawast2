---
layout: doc
title: "Cross-Origin Isolation Headers Missing"
permalink: /rules/http.headers.cross-origin-isolation.missing/
section: reference
rule: http.headers.cross-origin-isolation.missing
description: "Pages do not send Cross-Origin-Opener-Policy, Cross-Origin-Resource-Policy, or both."
---
<!-- Generated from the rule catalog by scripts/update-site-data.sh; edit internal/rules/catalog instead. -->
{% raw %}
<p class="rule-meta"><code>http.headers.cross-origin-isolation.missing</code> <span class="badge sev-info">info</span> <a class="badge" href="https://cwe.mitre.org/data/definitions/693.html">CWE-693</a></p>

## What it means

Pages do not send Cross-Origin-Opener-Policy, Cross-Origin-Resource-Policy, or both. Without COOP, a page another site opens (or that opens it) shares a browsing context group with it, which enables cross-window attacks and cross-site leaks of state, and Spectre-style reads of its memory. Without CORP, other sites can embed the page's responses (images, scripts, data) and read them through side channels. Cross-Origin-Embedder-Policy is listed when present, but its absence is not reported: it is needed only by pages that use cross-origin isolation features such as SharedArrayBuffer.

## How to fix it

Send Cross-Origin-Opener-Policy: same-origin (or same-origin-allow-popups for pages that open other sites' windows, such as payment or sign-in pop-ups) and Cross-Origin-Resource-Policy: same-origin (or same-site) on everything that isn't meant to be embedded by other sites.

## How yawast finds it

The [`http.headers`](/checks/#http.headers) check (Response headers): Checks for missing security headers (HSTS, including a weak max-age, X-Frame-Options, X-Content-Type-Options, Referrer-Policy, Permissions-Policy, Cross-Origin-Opener-Policy and -Resource-Policy), values browsers don't recognize, obsolete headers, and headers that disclose technology. Content-Security-Policy has its own check (http.csp). It runs at the passive level.

## References

- [MDN - Cross-Origin-Opener-Policy](https://developer.mozilla.org/en-US/docs/Web/HTTP/Headers/Cross-Origin-Opener-Policy)
- [web.dev - Making your website cross-origin isolated](https://web.dev/articles/coop-coep)
- [CWE-693](https://cwe.mitre.org/data/definitions/693.html)

## Related findings

- [Cross-Origin-Opener-Policy Set to unsafe-none](/rules/http.headers.coop.unsafe-none/) (`http.headers.coop.unsafe-none`)
- [Cross-Origin Isolation Header Not Recognized](/rules/http.headers.cross-origin-isolation.invalid/) (`http.headers.cross-origin-isolation.invalid`)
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
- [Clickjacking Protection Missing](/rules/http.headers.x-frame-options.missing/) (`http.headers.x-frame-options.missing`)
- [X-Pingback Header Present](/rules/http.headers.x-pingback.disclosure/) (`http.headers.x-pingback.disclosure`)
- [Technology Disclosure via X-Powered-By](/rules/http.headers.x-powered-by.disclosure/) (`http.headers.x-powered-by.disclosure`)
- [X-Runtime Header Present](/rules/http.headers.x-runtime.disclosure/) (`http.headers.x-runtime.disclosure`)
- [Deprecated X-XSS-Protection Header](/rules/http.headers.x-xss-protection.deprecated/) (`http.headers.x-xss-protection.deprecated`)

[All rules](/rules/) · [Suppressing a finding](/ci/#accepting-findings-ignore-rules)
{% endraw %}
