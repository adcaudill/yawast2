---
layout: doc
title: "HTML Character Set Not Declared"
permalink: /rules/http.headers.content-type.charset-missing/
section: reference
rule: http.headers.content-type.charset-missing
description: "An HTML page declares no character set in its Content-Type header or a meta tag, so browsers may guess an encoding, which has enabled XSS via alternative encodings such as UTF-7."
---
<!-- Generated from the rule catalog by scripts/update-site-data.sh; edit internal/rules/catalog instead. -->
{% raw %}
<p class="rule-meta"><code>http.headers.content-type.charset-missing</code> <span class="badge sev-info">info</span> <a class="badge" href="https://cwe.mitre.org/data/definitions/116.html">CWE-116</a></p>

## What it means

An HTML page declares no character set in its Content-Type header or a meta tag, so browsers may guess an encoding, which has enabled XSS via alternative encodings such as UTF-7.

## How to fix it

Send "Content-Type: text/html; charset=utf-8".

## How yawast finds it

The [`http.response`](/checks/#http.response) check (Response framing): Checks for conflicting duplicate headers, missing Content-Type or charset, and cookies set on responses that shared caches may store. It runs at the passive level.

## References

- [CWE-116](https://cwe.mitre.org/data/definitions/116.html)

## Related findings

- [Signed-In Page Served From a Shared Cache](/rules/http.cache.personal-served/) (`http.cache.personal-served`)
- [Cookie Set on a Cacheable Response](/rules/http.headers.cache-control.cookie-cacheable/) (`http.headers.cache-control.cookie-cacheable`)
- [Personal Pages Can Be Cached](/rules/http.headers.cache-control.personal-cacheable/) (`http.headers.cache-control.personal-cacheable`)
- [Content-Type Header Missing](/rules/http.headers.content-type.missing/) (`http.headers.content-type.missing`)
- [Conflicting Duplicate Header](/rules/http.headers.duplicate/) (`http.headers.duplicate`)

[All rules](/rules/) · [Suppressing a finding](/ci/#accepting-findings-ignore-rules)
{% endraw %}
