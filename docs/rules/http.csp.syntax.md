---
layout: doc
title: "Content-Security-Policy Syntax Problems"
permalink: /rules/http.csp.syntax/
section: reference
rule: http.csp.syntax
description: "The policy contains mistakes browsers accept silently, so it does not do what it appears to: unquoted keywords (self is a host name; 'self' is the keyword), a missing semicolon (the next directive's name becomes a source), misspelled or unknown directives (ignored), 'none' mixed with other sources, malformed nonces or hashes, repeated directives (only the first counts), or directives a \u003cmeta\u003e policy cannot set."
---
<!-- Generated from the rule catalog by scripts/update-site-data.sh; edit internal/rules/catalog instead. -->
{% raw %}
<p class="rule-meta"><code>http.csp.syntax</code> <span class="badge sev-low">low</span> <a class="badge" href="https://cwe.mitre.org/data/definitions/693.html">CWE-693</a></p>

## What it means

The policy contains mistakes browsers accept silently, so it does not do what it appears to: unquoted keywords (self is a host name; 'self' is the keyword), a missing semicolon (the next directive's name becomes a source), misspelled or unknown directives (ignored), 'none' mixed with other sources, malformed nonces or hashes, repeated directives (only the first counts), or directives a &lt;meta&gt; policy cannot set.

## How to fix it

Fix the listed problems; validate the policy with a CSP evaluator before deploying it.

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
- [Content-Security-Policy Does Not Restrict Plugins](/rules/http.csp.object-src/) (`http.csp.object-src`)
- [Content-Security-Policy Only in Report-Only Mode](/rules/http.csp.report-only/) (`http.csp.report-only`)
- [Content-Security-Policy Allows eval](/rules/http.csp.unsafe-eval/) (`http.csp.unsafe-eval`)
- [Content-Security-Policy Allows Inline Script](/rules/http.csp.unsafe-inline/) (`http.csp.unsafe-inline`)
- [Content-Security-Policy Allows Scripts From Any Host](/rules/http.csp.wildcard/) (`http.csp.wildcard`)
- [Content-Security-Policy Missing](/rules/http.headers.csp.missing/) (`http.headers.csp.missing`)

[All rules](/rules/) · [Suppressing a finding](/ci/#accepting-findings-ignore-rules)
{% endraw %}
