---
layout: doc
title: "Content-Security-Policy Does Not Restrict Plugins"
permalink: /rules/http.csp.object-src/
section: reference
rule: http.csp.object-src
description: "Neither object-src nor default-src restricts \u003cobject\u003e and \u003cembed\u003e."
---
<!-- Generated from the rule catalog by scripts/update-site-data.sh; edit internal/rules/catalog instead. -->
{% raw %}
<p class="rule-meta"><code>http.csp.object-src</code> <span class="badge sev-info">info</span> <a class="badge" href="https://cwe.mitre.org/data/definitions/693.html">CWE-693</a></p>

## What it means

Neither object-src nor default-src restricts &lt;object&gt; and &lt;embed&gt;. Browsers have dropped plugins, but object-src 'none' remains standard hardening, and older browsers could run plugin content around the script policy.

## How to fix it

Add "object-src 'none'".

## How yawast finds it

The [`http.csp`](/checks/#http.csp) check (Content-Security-Policy): Parses each page's Content-Security-Policy and evaluates it: inline script, eval, wildcards, bypassable allowlisted hosts, plugins, base-uri, nonce reuse, and syntax mistakes. It runs at the passive level.

## References

- [CWE-693](https://cwe.mitre.org/data/definitions/693.html)

## Related findings

- [Content-Security-Policy Allowlists Hosts With Known Bypasses](/rules/http.csp.allowlist-bypass/) (`http.csp.allowlist-bypass`)
- [Nonce-Based Content-Security-Policy Without base-uri](/rules/http.csp.base-uri/) (`http.csp.base-uri`)
- [Deprecated Content-Security-Policy Directives](/rules/http.csp.deprecated/) (`http.csp.deprecated`)
- [Content-Security-Policy Without Violation Reports](/rules/http.csp.no-reporting/) (`http.csp.no-reporting`)
- [Content-Security-Policy Does Not Restrict Scripts](/rules/http.csp.no-script-restriction/) (`http.csp.no-script-restriction`)
- [Weak Content-Security-Policy Nonce](/rules/http.csp.nonce/) (`http.csp.nonce`)
- [Content-Security-Policy Only in Report-Only Mode](/rules/http.csp.report-only/) (`http.csp.report-only`)
- [Content-Security-Policy Syntax Problems](/rules/http.csp.syntax/) (`http.csp.syntax`)
- [Content-Security-Policy Allows eval](/rules/http.csp.unsafe-eval/) (`http.csp.unsafe-eval`)
- [Content-Security-Policy Allows Inline Script](/rules/http.csp.unsafe-inline/) (`http.csp.unsafe-inline`)
- [Content-Security-Policy Allows Scripts From Any Host](/rules/http.csp.wildcard/) (`http.csp.wildcard`)
- [Content-Security-Policy Missing](/rules/http.headers.csp.missing/) (`http.headers.csp.missing`)

[All rules](/rules/) · [Suppressing a finding](/ci/#accepting-findings-ignore-rules)
{% endraw %}
