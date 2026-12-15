---
layout: doc
title: "Signed-In Page Served From a Shared Cache"
permalink: /rules/http.cache.personal-served/
section: reference
rule: http.cache.personal-served
description: "In a signed-in scan, a page showing the signed-in account's name came from a shared cache (a CDN or reverse proxy says it was a cache hit, or the response has an Age)."
---
<!-- Generated from the rule catalog by scripts/update-site-data.sh; edit internal/rules/catalog instead. -->
{% raw %}
<p class="rule-meta"><code>http.cache.personal-served</code> <span class="badge sev-high">high</span> <a class="badge" href="https://cwe.mitre.org/data/definitions/524.html">CWE-524</a> <a class="badge" href="https://cwe.mitre.org/data/definitions/525.html">CWE-525</a></p>

## What it means

In a signed-in scan, a page showing the signed-in account's name came from a shared cache (a CDN or reverse proxy says it was a cache hit, or the response has an Age). The cache stored one user's page, so it can serve that page, and the personal data in it, to the next person who asks for the same URL. OWASP ASVS asks that sensitive data not be cached in server components (V14.2.2).

## How to fix it

Send Cache-Control: private, no-store on pages with personal data, and have the cache bypass requests carrying a session cookie or Authorization header (most CDNs need a rule for it); purge what the cache already holds.

## How yawast finds it

The [`http.response`](/checks/#http.response) check (Response framing): Checks for conflicting duplicate headers, missing Content-Type or charset, and cookies set on responses that shared caches may store. It runs at the passive level.

## References

- [OWASP ASVS 5.0 - V14.2.2](https://github.com/OWASP/ASVS/blob/v5.0.0/5.0/en/0x23-V14-Data-Protection.md)
- [CWE-524](https://cwe.mitre.org/data/definitions/524.html)
- [CWE-525](https://cwe.mitre.org/data/definitions/525.html)

## Related findings

- [Cookie Set on a Cacheable Response](/rules/http.headers.cache-control.cookie-cacheable/) (`http.headers.cache-control.cookie-cacheable`)
- [Personal Pages Can Be Cached](/rules/http.headers.cache-control.personal-cacheable/) (`http.headers.cache-control.personal-cacheable`)
- [HTML Character Set Not Declared](/rules/http.headers.content-type.charset-missing/) (`http.headers.content-type.charset-missing`)
- [Content-Type Header Missing](/rules/http.headers.content-type.missing/) (`http.headers.content-type.missing`)
- [Conflicting Duplicate Header](/rules/http.headers.duplicate/) (`http.headers.duplicate`)

[All rules](/rules/) · [Suppressing a finding](/ci/#accepting-findings-ignore-rules)
{% endraw %}
