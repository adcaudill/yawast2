---
layout: doc
title: "Personal Pages Can Be Cached"
permalink: /rules/http.headers.cache-control.personal-cacheable/
section: reference
rule: http.headers.cache-control.personal-cacheable
description: "Pages that show the signed-in account's details have no Cache-Control no-store or private, so shared caches (proxies, CDNs) may store them and serve them to other users, and they stay in the browser's cache after signing out."
---
<!-- Generated from the rule catalog by scripts/update-site-data.sh; edit internal/rules/catalog instead. -->
{% raw %}
<p class="rule-meta"><code>http.headers.cache-control.personal-cacheable</code> <span class="badge sev-low">low</span> <a class="badge" href="https://cwe.mitre.org/data/definitions/524.html">CWE-524</a> <a class="badge" href="https://cwe.mitre.org/data/definitions/525.html">CWE-525</a></p>

## What it means

Pages that show the signed-in account's details have no Cache-Control no-store or private, so shared caches (proxies, CDNs) may store them and serve them to other users, and they stay in the browser's cache after signing out. Checked in signed-in scans, on pages that show the account's name.

## How to fix it

Send "Cache-Control: no-store" on pages with personal data (or "private" where browser caching is acceptable).

## How yawast finds it

The [`http.response`](/checks/#http.response) check (Response framing): Checks for conflicting duplicate headers, missing Content-Type or charset, and cookies set on responses that shared caches may store. It runs at the passive level.

## References

- [CWE-524](https://cwe.mitre.org/data/definitions/524.html)
- [CWE-525](https://cwe.mitre.org/data/definitions/525.html)

## Related findings

- [Signed-In Page Served From a Shared Cache](/rules/http.cache.personal-served/) (`http.cache.personal-served`)
- [Cookie Set on a Cacheable Response](/rules/http.headers.cache-control.cookie-cacheable/) (`http.headers.cache-control.cookie-cacheable`)
- [HTML Character Set Not Declared](/rules/http.headers.content-type.charset-missing/) (`http.headers.content-type.charset-missing`)
- [Content-Type Header Missing](/rules/http.headers.content-type.missing/) (`http.headers.content-type.missing`)
- [Conflicting Duplicate Header](/rules/http.headers.duplicate/) (`http.headers.duplicate`)

[All rules](/rules/) · [Suppressing a finding](/ci/#accepting-findings-ignore-rules)
{% endraw %}
