---
layout: doc
title: "CORS Allows Any Origin"
permalink: /rules/http.cors.wildcard/
section: reference
rule: http.cors.wildcard
description: "The response sends Access-Control-Allow-Origin: *, letting any site read it."
---
<!-- Generated from the rule catalog by scripts/update-site-data.sh; edit internal/rules/catalog instead. -->
{% raw %}
<p class="rule-meta"><code>http.cors.wildcard</code> <span class="badge sev-info">info</span> <a class="badge" href="https://cwe.mitre.org/data/definitions/942.html">CWE-942</a></p>

## What it means

The response sends Access-Control-Allow-Origin: *, letting any site read it. This is appropriate for public data; browsers refuse to combine it with credentials, so authenticated data is not exposed this way.

## How to fix it

Confirm the resource is public; otherwise restrict allowed origins.

## How yawast finds it

The [`http.cors`](/checks/#http.cors) check (CORS policy): Reports Access-Control-Allow-Origin: * and probes pages with foreign, null, look-alike (prefix and suffix matches, characters browsers accept in host names, unescaped dots), subdomain, and http:// origins, to find those allowed together with Access-Control-Allow-Credentials, and sends a private network preflight to see whether any origin may reach the site from a public page. It runs at the safe level.

## References

- [CWE-942](https://cwe.mitre.org/data/definitions/942.html)

## Related findings

- [CORS Trusts an http:// Origin with Credentials](/rules/http.cors.http-origin-trusted/) (`http.cors.http-origin-trusted`)
- [CORS Reflects Arbitrary Origins with Credentials](/rules/http.cors.origin-reflected/) (`http.cors.origin-reflected`)
- [CORS Allows Private Network Access From Any Origin](/rules/http.cors.private-network/) (`http.cors.private-network`)
- [CORS Trusts Every Subdomain with Credentials](/rules/http.cors.subdomain-trusted/) (`http.cors.subdomain-trusted`)

[All rules](/rules/) · [Suppressing a finding](/ci/#accepting-findings-ignore-rules)
{% endraw %}
