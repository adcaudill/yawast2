---
layout: doc
title: "CORS Trusts an http:// Origin with Credentials"
permalink: /rules/http.cors.http-origin-trusted/
section: reference
rule: http.cors.http-origin-trusted
description: "This HTTPS site allows its own name over plain http:// as an origin, with credentials."
---
<!-- Generated from the rule catalog by scripts/update-site-data.sh; edit internal/rules/catalog instead. -->
{% raw %}
<p class="rule-meta"><code>http.cors.http-origin-trusted</code> <span class="badge sev-low">low</span> <a class="badge" href="https://cwe.mitre.org/data/definitions/942.html">CWE-942</a> <a class="badge" href="https://cwe.mitre.org/data/definitions/319.html">CWE-319</a></p>

## What it means

This HTTPS site allows its own name over plain http:// as an origin, with credentials. An attacker on the network (public Wi-Fi, a compromised router) can answer a request for the http:// site with a script of their own, which then makes authenticated requests to the HTTPS site and reads the responses, undoing what HTTPS protects.

## How to fix it

Allow only https:// origins. HSTS with includeSubDomains (and preload) keeps browsers from loading the http:// site at all.

## How yawast finds it

The [`http.cors`](/checks/#http.cors) check (CORS policy): Reports Access-Control-Allow-Origin: * and probes pages with foreign, null, look-alike (prefix and suffix matches, characters browsers accept in host names, unescaped dots), subdomain, and http:// origins, to find those allowed together with Access-Control-Allow-Credentials, and sends a private network preflight to see whether any origin may reach the site from a public page. It runs at the safe level.

## References

- [PortSwigger - CORS vulnerabilities](https://portswigger.net/web-security/cors)
- [CWE-942](https://cwe.mitre.org/data/definitions/942.html)
- [CWE-319](https://cwe.mitre.org/data/definitions/319.html)

## Related findings

- [CORS Reflects Arbitrary Origins with Credentials](/rules/http.cors.origin-reflected/) (`http.cors.origin-reflected`)
- [CORS Allows Private Network Access From Any Origin](/rules/http.cors.private-network/) (`http.cors.private-network`)
- [CORS Trusts Every Subdomain with Credentials](/rules/http.cors.subdomain-trusted/) (`http.cors.subdomain-trusted`)
- [CORS Allows Any Origin](/rules/http.cors.wildcard/) (`http.cors.wildcard`)

[All rules](/rules/) · [Suppressing a finding](/ci/#accepting-findings-ignore-rules)
{% endraw %}
