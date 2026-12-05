---
layout: doc
title: "Web Cache Poisoning"
permalink: /rules/http.cache-poisoning/
section: reference
rule: http.cache-poisoning
description: "A cache in front of the site stores responses built from a header it does not key on: a page requested with a forged host in that header (X-Forwarded-Host or similar) was then served, forged host included, to a request without the header."
---
<!-- Generated from the rule catalog by scripts/update-site-data.sh; edit internal/rules/catalog instead. -->
{% raw %}
<p class="rule-meta"><code>http.cache-poisoning</code> <span class="badge sev-high">high</span> <a class="badge" href="https://cwe.mitre.org/data/definitions/349.html">CWE-349</a> <a class="badge" href="https://cwe.mitre.org/data/definitions/444.html">CWE-444</a></p>

## What it means

A cache in front of the site stores responses built from a header it does not key on: a page requested with a forged host in that header (X-Forwarded-Host or similar) was then served, forged host included, to a request without the header. An attacker can make the cache serve every visitor a page whose links, scripts, or redirects point at their host. The scanner used a unique URL, so no real page was affected. The evidence names the header and the cache's response headers.

## How to fix it

Do not build responses from unkeyed headers (accept X-Forwarded-Host only from your own proxies, or not at all), or add the header to the cache key (Vary), and do not cache responses that reflect request headers.

## How yawast finds it

The [`http.cache-poisoning`](/checks/#http.cache-poisoning) check (Web cache poisoning): Requests pages under unique cache-busting URLs with forged-host headers (X-Forwarded-Host and similar), and reports responses a cache then serves to requests without the header. It runs at the safe level.

## References

- [PortSwigger - Web cache poisoning](https://portswigger.net/web-security/web-cache-poisoning)
- [CWE-349](https://cwe.mitre.org/data/definitions/349.html)
- [CWE-444](https://cwe.mitre.org/data/definitions/444.html)

[All rules](/rules/) · [Suppressing a finding](/ci/#accepting-findings-ignore-rules)
{% endraw %}
