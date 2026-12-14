---
layout: doc
title: "Weak Content-Security-Policy Nonce"
permalink: /rules/http.csp.nonce/
section: reference
rule: http.csp.nonce
description: "The policy's nonce can be predicted: it was the same in two responses (a page cached with its nonce, or a fixed value), or it is too short to be unguessable."
---
<!-- Generated from the rule catalog by scripts/update-site-data.sh; edit internal/rules/catalog instead. -->
{% raw %}
<p class="rule-meta"><code>http.csp.nonce</code> <span class="badge sev-low">low</span> <a class="badge" href="https://cwe.mitre.org/data/definitions/330.html">CWE-330</a></p>

## What it means

The policy's nonce can be predicted: it was the same in two responses (a page cached with its nonce, or a fixed value), or it is too short to be unguessable. Injected script can carry the nonce and run.

## How to fix it

Generate a new random nonce of at least 128 bits for every response, and do not cache pages that carry one.

## How yawast finds it

The [`http.csp`](/checks/#http.csp) check (Content-Security-Policy): Parses each page's Content-Security-Policy and evaluates it: inline script, eval, wildcards, bypassable allowlisted hosts, plugins, base-uri, nonce reuse, and syntax mistakes. It runs at the passive level.

## References

- [CWE-330](https://cwe.mitre.org/data/definitions/330.html)

## Related findings

- [Content-Security-Policy Allowlists Hosts With Known Bypasses](/rules/http.csp.allowlist-bypass/) (`http.csp.allowlist-bypass`)
- [Nonce-Based Content-Security-Policy Without base-uri](/rules/http.csp.base-uri/) (`http.csp.base-uri`)
- [Deprecated Content-Security-Policy Directives](/rules/http.csp.deprecated/) (`http.csp.deprecated`)
- [Content-Security-Policy Without Violation Reports](/rules/http.csp.no-reporting/) (`http.csp.no-reporting`)
- [Content-Security-Policy Does Not Restrict Scripts](/rules/http.csp.no-script-restriction/) (`http.csp.no-script-restriction`)
- [Content-Security-Policy Does Not Restrict Plugins](/rules/http.csp.object-src/) (`http.csp.object-src`)
- [Content-Security-Policy Only in Report-Only Mode](/rules/http.csp.report-only/) (`http.csp.report-only`)
- [Content-Security-Policy Syntax Problems](/rules/http.csp.syntax/) (`http.csp.syntax`)
- [Content-Security-Policy Allows eval](/rules/http.csp.unsafe-eval/) (`http.csp.unsafe-eval`)
- [Content-Security-Policy Allows Inline Script](/rules/http.csp.unsafe-inline/) (`http.csp.unsafe-inline`)
- [Content-Security-Policy Allows Scripts From Any Host](/rules/http.csp.wildcard/) (`http.csp.wildcard`)
- [Content-Security-Policy Missing](/rules/http.headers.csp.missing/) (`http.headers.csp.missing`)

[All rules](/rules/) · [Suppressing a finding](/ci/#accepting-findings-ignore-rules)
{% endraw %}
