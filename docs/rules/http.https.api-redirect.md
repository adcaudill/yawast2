---
layout: doc
title: "API Redirects Plain HTTP to HTTPS"
permalink: /rules/http.https.api-redirect/
section: reference
rule: http.https.api-redirect
description: "The site's API endpoints answer a plain-HTTP request with a redirect to HTTPS instead of refusing it."
---
<!-- Generated from the rule catalog by scripts/update-site-data.sh; edit internal/rules/catalog instead. -->
{% raw %}
<p class="rule-meta"><code>http.https.api-redirect</code> <span class="badge sev-info">info</span> <a class="badge" href="https://cwe.mitre.org/data/definitions/319.html">CWE-319</a></p>

## What it means

The site's API endpoints answer a plain-HTTP request with a redirect to HTTPS instead of refusing it. A browser loading a page follows the redirect before sending anything that matters, but an API client has already sent its request, with its token, cookies, and body, unencrypted by the time it reads the redirect; many clients follow it silently, so a misconfigured one never notices. OWASP ASVS asks that only user-facing endpoints redirect, and others not (V4.1.2).

## How to fix it

Refuse plain HTTP on API paths (close the connection, or answer 403 or 426 without a redirect), keep the HTTP-to-HTTPS redirect for pages only, and use HSTS.

## How yawast finds it

The [`http.https-api`](/checks/#http.https-api) check (API endpoints redirecting HTTP to HTTPS): Requests a few of the site's API endpoints over plain HTTP, and reports those that redirect to HTTPS instead of refusing. It runs at the safe level.

## References

- [OWASP ASVS 5.0 - V4.1.2](https://github.com/OWASP/ASVS/blob/v5.0.0/5.0/en/0x13-V4-API-and-Web-Service.md)
- [CWE-319](https://cwe.mitre.org/data/definitions/319.html)

[All rules](/rules/) · [Suppressing a finding](/ci/#accepting-findings-ignore-rules)
{% endraw %}
