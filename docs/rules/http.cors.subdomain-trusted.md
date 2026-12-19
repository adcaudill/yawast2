---
layout: doc
title: "CORS Trusts Every Subdomain with Credentials"
permalink: /rules/http.cors.subdomain-trusted/
section: reference
rule: http.cors.subdomain-trusted
description: "The response allows a random subdomain of the site's domain as an origin, with credentials, so every subdomain is trusted to make authenticated requests and read the responses."
---
<!-- Generated from the rule catalog by scripts/update-site-data.sh; edit internal/rules/catalog instead. -->
{% raw %}
<p class="rule-meta"><code>http.cors.subdomain-trusted</code> <span class="badge sev-low">low</span> <a class="badge" href="https://cwe.mitre.org/data/definitions/942.html">CWE-942</a></p>

## What it means

The response allows a random subdomain of the site's domain as an origin, with credentials, so every subdomain is trusted to make authenticated requests and read the responses. A cross-site scripting flaw on any of them, or one taken over (a CNAME left pointing at a deleted cloud resource), then reads this site's data as its users.

## How to fix it

Allow only the origins that need access, by name, rather than every subdomain; at least, keep every subdomain trusted this way to the same standard as this site.

## How yawast finds it

The [`http.cors`](/checks/#http.cors) check (CORS policy): Reports Access-Control-Allow-Origin: * and probes pages with foreign, null, look-alike (prefix and suffix matches, characters browsers accept in host names, unescaped dots), subdomain, and http:// origins, to find those allowed together with Access-Control-Allow-Credentials, and sends a private network preflight to see whether any origin may reach the site from a public page. It runs at the safe level.

## References

- [PortSwigger - CORS vulnerabilities](https://portswigger.net/web-security/cors)
- [CWE-942](https://cwe.mitre.org/data/definitions/942.html)

## Related findings

- [CORS Trusts an http:// Origin with Credentials](/rules/http.cors.http-origin-trusted/) (`http.cors.http-origin-trusted`)
- [CORS Reflects Arbitrary Origins with Credentials](/rules/http.cors.origin-reflected/) (`http.cors.origin-reflected`)
- [CORS Allows Private Network Access From Any Origin](/rules/http.cors.private-network/) (`http.cors.private-network`)
- [CORS Allows Any Origin](/rules/http.cors.wildcard/) (`http.cors.wildcard`)

[All rules](/rules/) · [Suppressing a finding](/ci/#accepting-findings-ignore-rules)
{% endraw %}
