---
layout: doc
title: "Cookie Set on a Cacheable Response"
permalink: /rules/http.headers.cache-control.cookie-cacheable/
section: reference
rule: http.headers.cache-control.cookie-cacheable
description: "A response that sets a cookie can be stored by shared caches (it has no Cache-Control: no-store or private, or is explicitly public), so a cache may serve one user's session cookie to others."
---
<!-- Generated from the rule catalog by scripts/update-site-data.sh; edit internal/rules/catalog instead. -->
{% raw %}
<p class="rule-meta"><code>http.headers.cache-control.cookie-cacheable</code> <span class="badge sev-low">low</span> <a class="badge" href="https://cwe.mitre.org/data/definitions/524.html">CWE-524</a></p>

## What it means

A response that sets a cookie can be stored by shared caches (it has no Cache-Control: no-store or private, or is explicitly public), so a cache may serve one user's session cookie to others.

## How to fix it

Send "Cache-Control: no-store" (or private) on responses that set session cookies.

## How yawast finds it

The [`http.response`](/checks/#http.response) check (Response framing): Checks for conflicting duplicate headers, missing Content-Type or charset, and cookies set on responses that shared caches may store. It runs at the passive level.

## References

- [CWE-524](https://cwe.mitre.org/data/definitions/524.html)

## Related findings

- [Signed-In Page Served From a Shared Cache](/rules/http.cache.personal-served/) (`http.cache.personal-served`)
- [Personal Pages Can Be Cached](/rules/http.headers.cache-control.personal-cacheable/) (`http.headers.cache-control.personal-cacheable`)
- [HTML Character Set Not Declared](/rules/http.headers.content-type.charset-missing/) (`http.headers.content-type.charset-missing`)
- [Content-Type Header Missing](/rules/http.headers.content-type.missing/) (`http.headers.content-type.missing`)
- [Conflicting Duplicate Header](/rules/http.headers.duplicate/) (`http.headers.duplicate`)

[All rules](/rules/) · [Suppressing a finding](/ci/#accepting-findings-ignore-rules)
{% endraw %}
