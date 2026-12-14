---
layout: doc
title: "Content-Security-Policy Without Violation Reports"
permalink: /rules/http.csp.no-reporting/
section: reference
rule: http.csp.no-reporting
description: "The site enforces a Content-Security-Policy but none of its policies says where to report violations (report-uri or report-to)."
---
<!-- Generated from the rule catalog by scripts/update-site-data.sh; edit internal/rules/catalog instead. -->
{% raw %}
<p class="rule-meta"><code>http.csp.no-reporting</code> <span class="badge sev-info">info</span> <a class="badge" href="https://cwe.mitre.org/data/definitions/778.html">CWE-778</a></p>

## What it means

The site enforces a Content-Security-Policy but none of its policies says where to report violations (report-uri or report-to). Browsers block what the policy forbids without telling anyone, so an injected script the policy stopped, an attack in progress, or a page the policy breaks goes unnoticed. OWASP ASVS asks for a reporting location at level 3 (V3.4.7).

## How to fix it

Add report-to with a Reporting-Endpoints header (and report-uri for browsers without the Reporting API), pointing at an endpoint you monitor, or a reporting service.

## How yawast finds it

The [`http.csp`](/checks/#http.csp) check (Content-Security-Policy): Parses each page's Content-Security-Policy and evaluates it: inline script, eval, wildcards, bypassable allowlisted hosts, plugins, base-uri, nonce reuse, and syntax mistakes. It runs at the passive level.

## References

- [MDN - CSP report-to](https://developer.mozilla.org/en-US/docs/Web/HTTP/Reference/Headers/Content-Security-Policy/report-to)
- [OWASP ASVS 5.0 - V3.4.7](https://github.com/OWASP/ASVS/blob/v5.0.0/5.0/en/0x12-V3-Web-Frontend-Security.md)
- [CWE-778](https://cwe.mitre.org/data/definitions/778.html)

## Related findings

- [Content-Security-Policy Allowlists Hosts With Known Bypasses](/rules/http.csp.allowlist-bypass/) (`http.csp.allowlist-bypass`)
- [Nonce-Based Content-Security-Policy Without base-uri](/rules/http.csp.base-uri/) (`http.csp.base-uri`)
- [Deprecated Content-Security-Policy Directives](/rules/http.csp.deprecated/) (`http.csp.deprecated`)
- [Content-Security-Policy Does Not Restrict Scripts](/rules/http.csp.no-script-restriction/) (`http.csp.no-script-restriction`)
- [Weak Content-Security-Policy Nonce](/rules/http.csp.nonce/) (`http.csp.nonce`)
- [Content-Security-Policy Does Not Restrict Plugins](/rules/http.csp.object-src/) (`http.csp.object-src`)
- [Content-Security-Policy Only in Report-Only Mode](/rules/http.csp.report-only/) (`http.csp.report-only`)
- [Content-Security-Policy Syntax Problems](/rules/http.csp.syntax/) (`http.csp.syntax`)
- [Content-Security-Policy Allows eval](/rules/http.csp.unsafe-eval/) (`http.csp.unsafe-eval`)
- [Content-Security-Policy Allows Inline Script](/rules/http.csp.unsafe-inline/) (`http.csp.unsafe-inline`)
- [Content-Security-Policy Allows Scripts From Any Host](/rules/http.csp.wildcard/) (`http.csp.wildcard`)
- [Content-Security-Policy Missing](/rules/http.headers.csp.missing/) (`http.headers.csp.missing`)

[All rules](/rules/) · [Suppressing a finding](/ci/#accepting-findings-ignore-rules)
{% endraw %}
