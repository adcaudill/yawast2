---
layout: doc
title: "Domain Not on the HSTS Preload List"
permalink: /rules/http.hsts.not-preloaded/
section: reference
rule: http.hsts.not-preloaded
description: "The site's registrable domain isn't on the browsers' HSTS preload list (hstspreload.org's status for it is given)."
---
<!-- Generated from the rule catalog by scripts/update-site-data.sh; edit internal/rules/catalog instead. -->
{% raw %}
<p class="rule-meta"><code>http.hsts.not-preloaded</code> <span class="badge sev-info">info</span> <a class="badge" href="https://cwe.mitre.org/data/definitions/319.html">CWE-319</a></p>

## What it means

The site's registrable domain isn't on the browsers' HSTS preload list (hstspreload.org's status for it is given). Browsers then learn to use HTTPS for it only from a first visit's Strict-Transport-Security header: that first visit, and any after the policy expires, can be downgraded to plain HTTP by someone on the network path. OWASP ASVS asks for preloading at level 3 (V3.7.4). Reported by the opt-in http.hsts.preload check, which asks hstspreload.org.

## How to fix it

Serve every subdomain over HTTPS, send "Strict-Transport-Security: max-age=31536000; includeSubDomains; preload" from the domain itself, and submit it at hstspreload.org (removal is slow: be sure).

## How yawast finds it

The [`http.hsts.preload`](/checks/#http.hsts.preload) check (HSTS preload status): Asks hstspreload.org whether the domain is on the browsers' HSTS preload list (sends the domain to hstspreload.org; off by default). It runs at the passive level, off by default (run it with `--enable http.hsts.preload`).

## References

- [HSTS Preload List Submission](https://hstspreload.org/)
- [CWE-319](https://cwe.mitre.org/data/definitions/319.html)

[All rules](/rules/) · [Suppressing a finding](/ci/#accepting-findings-ignore-rules)
{% endraw %}
