---
layout: doc
title: "Content-Type Header Missing"
permalink: /rules/http.headers.content-type.missing/
section: reference
rule: http.headers.content-type.missing
description: "A response with a body has no Content-Type, leaving browsers to guess (sniff) how to interpret it."
---
<!-- Generated from the rule catalog by scripts/update-site-data.sh; edit internal/rules/catalog instead. -->
{% raw %}
<p class="rule-meta"><code>http.headers.content-type.missing</code> <span class="badge sev-low">low</span> <a class="badge" href="https://cwe.mitre.org/data/definitions/16.html">CWE-16</a></p>

## What it means

A response with a body has no Content-Type, leaving browsers to guess (sniff) how to interpret it.

## How to fix it

Send an accurate Content-Type on every response with a body.

## How yawast finds it

The [`http.response`](/checks/#http.response) check (Response framing): Checks for conflicting duplicate headers, missing Content-Type or charset, and cookies set on responses that shared caches may store. It runs at the passive level.

## References

- [CWE-16](https://cwe.mitre.org/data/definitions/16.html)

## Related findings

- [Signed-In Page Served From a Shared Cache](/rules/http.cache.personal-served/) (`http.cache.personal-served`)
- [Cookie Set on a Cacheable Response](/rules/http.headers.cache-control.cookie-cacheable/) (`http.headers.cache-control.cookie-cacheable`)
- [Personal Pages Can Be Cached](/rules/http.headers.cache-control.personal-cacheable/) (`http.headers.cache-control.personal-cacheable`)
- [HTML Character Set Not Declared](/rules/http.headers.content-type.charset-missing/) (`http.headers.content-type.charset-missing`)
- [Conflicting Duplicate Header](/rules/http.headers.duplicate/) (`http.headers.duplicate`)

[All rules](/rules/) · [Suppressing a finding](/ci/#accepting-findings-ignore-rules)
{% endraw %}
