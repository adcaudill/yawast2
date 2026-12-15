---
layout: doc
title: "Arbitrary HTTP Methods Accepted"
permalink: /rules/http.methods.arbitrary/
section: reference
rule: http.methods.arbitrary
description: "The server answered a request with a method that doesn't exist (a random name, given in the evidence) as it answers GET."
---
<!-- Generated from the rule catalog by scripts/update-site-data.sh; edit internal/rules/catalog instead. -->
{% raw %}
<p class="rule-meta"><code>http.methods.arbitrary</code> <span class="badge sev-low">low</span> <a class="badge" href="https://cwe.mitre.org/data/definitions/650.html">CWE-650</a></p>

## What it means

The server answered a request with a method that doesn't exist (a random name, given in the evidence) as it answers GET. It doesn't restrict methods: whatever sits in front of it that filters by method (a WAF rule, an access rule for GET and POST only, a cache keyed on method) can be bypassed with a made-up one, and handlers run for methods they never expected. OWASP ASVS asks that only the methods the application uses be accepted, and others blocked (V4.1.4).

## How to fix it

Allow only the methods each route uses (GET, HEAD, POST, and those your API needs), and answer others with 405 Method Not Allowed: in the web server (Apache's LimitExcept, nginx's limit_except) or the framework's router.

## How yawast finds it

The [`http.methods`](/checks/#http.methods) check (HTTP methods): Detects TRACE echoing (confirmed with a marker header), WebDAV PROPFIND, and risky methods advertised by OPTIONS. It runs at the safe level.

## References

- [OWASP ASVS 5.0 - V4.1.4](https://github.com/OWASP/ASVS/blob/v5.0.0/5.0/en/0x13-V4-API-and-Web-Service.md)
- [CWE-650](https://cwe.mitre.org/data/definitions/650.html)

## Related findings

- [Risky HTTP Methods Advertised](/rules/http.methods.risky-allowed/) (`http.methods.risky-allowed`)
- [HTTP TRACE Enabled](/rules/http.methods.trace/) (`http.methods.trace`)
- [WebDAV Enabled](/rules/http.methods.webdav/) (`http.methods.webdav`)

[All rules](/rules/) · [Suppressing a finding](/ci/#accepting-findings-ignore-rules)
{% endraw %}
