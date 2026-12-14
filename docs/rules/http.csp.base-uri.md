---
layout: doc
title: "Nonce-Based Content-Security-Policy Without base-uri"
permalink: /rules/http.csp.base-uri/
section: reference
rule: http.csp.base-uri
description: "The policy allows scripts by nonce or hash but does not set base-uri (which default-src does not cover)."
---
<!-- Generated from the rule catalog by scripts/update-site-data.sh; edit internal/rules/catalog instead. -->
{% raw %}
<p class="rule-meta"><code>http.csp.base-uri</code> <span class="badge sev-low">low</span> <a class="badge" href="https://cwe.mitre.org/data/definitions/693.html">CWE-693</a></p>

## What it means

The policy allows scripts by nonce or hash but does not set base-uri (which default-src does not cover). Injected &lt;base href&gt; changes where the page's relative script URLs load from, so an attacker's scripts load with the page's own nonce.

## How to fix it

Add "base-uri 'none'" (or 'self').

## How yawast finds it

The [`http.csp`](/checks/#http.csp) check (Content-Security-Policy): Parses each page's Content-Security-Policy and evaluates it: inline script, eval, wildcards, bypassable allowlisted hosts, plugins, base-uri, nonce reuse, and syntax mistakes. It runs at the passive level.

## References

- [CWE-693](https://cwe.mitre.org/data/definitions/693.html)

## Related findings

- [Content-Security-Policy Allowlists Hosts With Known Bypasses](/rules/http.csp.allowlist-bypass/) (`http.csp.allowlist-bypass`)
- [Deprecated Content-Security-Policy Directives](/rules/http.csp.deprecated/) (`http.csp.deprecated`)
- [Content-Security-Policy Without Violation Reports](/rules/http.csp.no-reporting/) (`http.csp.no-reporting`)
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
