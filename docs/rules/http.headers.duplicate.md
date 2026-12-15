---
layout: doc
title: "Conflicting Duplicate Header"
permalink: /rules/http.headers.duplicate/
section: reference
rule: http.headers.duplicate
description: "A header that may only appear once was sent multiple times with different values."
---
<!-- Generated from the rule catalog by scripts/update-site-data.sh; edit internal/rules/catalog instead. -->
{% raw %}
<p class="rule-meta"><code>http.headers.duplicate</code> <span class="badge sev-low">low</span> <a class="badge" href="https://cwe.mitre.org/data/definitions/436.html">CWE-436</a></p>

## What it means

A header that may only appear once was sent multiple times with different values. Browsers, proxies, and caches resolve the conflict differently, so security headers may not apply as intended.

## How to fix it

Ensure each such header is set exactly once (often it is added by both the application and a proxy).

## How yawast finds it

The [`http.response`](/checks/#http.response) check (Response framing): Checks for conflicting duplicate headers, missing Content-Type or charset, and cookies set on responses that shared caches may store. It runs at the passive level.

## References

- [CWE-436](https://cwe.mitre.org/data/definitions/436.html)

## Related findings

- [Signed-In Page Served From a Shared Cache](/rules/http.cache.personal-served/) (`http.cache.personal-served`)
- [Cookie Set on a Cacheable Response](/rules/http.headers.cache-control.cookie-cacheable/) (`http.headers.cache-control.cookie-cacheable`)
- [Personal Pages Can Be Cached](/rules/http.headers.cache-control.personal-cacheable/) (`http.headers.cache-control.personal-cacheable`)
- [HTML Character Set Not Declared](/rules/http.headers.content-type.charset-missing/) (`http.headers.content-type.charset-missing`)
- [Content-Type Header Missing](/rules/http.headers.content-type.missing/) (`http.headers.content-type.missing`)

[All rules](/rules/) · [Suppressing a finding](/ci/#accepting-findings-ignore-rules)
{% endraw %}
