---
layout: doc
title: "CORS Allows Private Network Access From Any Origin"
permalink: /rules/http.cors.private-network/
section: reference
rule: http.cors.private-network
description: "The site answers a preflight from a foreign origin asking for private network access (Access-Control-Request-Private-Network) with Access-Control-Allow-Private-Network: true."
---
<!-- Generated from the rule catalog by scripts/update-site-data.sh; edit internal/rules/catalog instead. -->
{% raw %}
<p class="rule-meta"><code>http.cors.private-network</code> <span class="badge sev-low">low</span> <a class="badge" href="https://cwe.mitre.org/data/definitions/942.html">CWE-942</a></p>

## What it means

The site answers a preflight from a foreign origin asking for private network access (Access-Control-Request-Private-Network) with Access-Control-Allow-Private-Network: true. Browsers let a public web page send requests to a server on a private network (a device's admin page, an internal API) only when that server allows it: one that allows it for any origin can be reached, through its users' browsers, from any page they visit. Flask-CORS before 5.0.0 allowed it by default (CVE-2024-6221). It matters most for a site on a private network or a user's own machine.

## How to fix it

Don't allow private network access, or allow it only for the origins that need it (Flask-CORS: allow_private_network=False, the default from 5.0.0).

## How yawast finds it

The [`http.cors`](/checks/#http.cors) check (CORS policy): Reports Access-Control-Allow-Origin: * and probes pages with foreign, null, look-alike (prefix and suffix matches, characters browsers accept in host names, unescaped dots), subdomain, and http:// origins, to find those allowed together with Access-Control-Allow-Credentials, and sends a private network preflight to see whether any origin may reach the site from a public page. It runs at the safe level.

## References

- [Private Network Access (WICG)](https://wicg.github.io/private-network-access/)
- [GHSA-hxwh-jpp2-84pm (CVE-2024-6221)](https://github.com/advisories/GHSA-hxwh-jpp2-84pm)
- [CWE-942](https://cwe.mitre.org/data/definitions/942.html)

## Related findings

- [CORS Trusts an http:// Origin with Credentials](/rules/http.cors.http-origin-trusted/) (`http.cors.http-origin-trusted`)
- [CORS Reflects Arbitrary Origins with Credentials](/rules/http.cors.origin-reflected/) (`http.cors.origin-reflected`)
- [CORS Trusts Every Subdomain with Credentials](/rules/http.cors.subdomain-trusted/) (`http.cors.subdomain-trusted`)
- [CORS Allows Any Origin](/rules/http.cors.wildcard/) (`http.cors.wildcard`)

[All rules](/rules/) · [Suppressing a finding](/ci/#accepting-findings-ignore-rules)
{% endraw %}
