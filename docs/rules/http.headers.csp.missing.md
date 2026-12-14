---
layout: doc
title: "Content-Security-Policy Missing"
permalink: /rules/http.headers.csp.missing/
section: reference
rule: http.headers.csp.missing
description: "Pages do not send a Content-Security-Policy (as a header or a \u003cmeta\u003e element), which limits the impact of cross-site scripting and other injection by restricting where scripts and other resources may load from."
---
<!-- Generated from the rule catalog by scripts/update-site-data.sh; edit internal/rules/catalog instead. -->
{% raw %}
<p class="rule-meta"><code>http.headers.csp.missing</code> <span class="badge sev-low">low</span> <a class="badge" href="https://cwe.mitre.org/data/definitions/693.html">CWE-693</a></p>

## What it means

Pages do not send a Content-Security-Policy (as a header or a &lt;meta&gt; element), which limits the impact of cross-site scripting and other injection by restricting where scripts and other resources may load from.

## Impact

Without a Content-Security-Policy, any script that gets into a page (through cross-site scripting or a compromised third-party script) runs with the page's full privileges, and nothing limits where the page loads code from or sends data to.

## How it works

A Content-Security-Policy tells browsers which scripts, styles, frames, and
connections a page may use. It is a second line of defense: it doesn't fix
XSS, but a strict policy stops most injected scripts from running.

## How to fix it

Start with a nonce-based policy, which works with most applications:

```text
Content-Security-Policy: script-src 'nonce-{random}' 'strict-dynamic'; object-src 'none'; base-uri 'none'
```

Generate a new random nonce for each response and add it to your `<script>`
tags (`<script nonce="{random}">`). `'strict-dynamic'` lets those scripts
load others. Roll it out with `Content-Security-Policy-Report-Only` first to
see what would break. Avoid `'unsafe-inline'` and `'unsafe-eval'` in
`script-src`: they disable most of the protection. yawast's `http.csp.*`
rules review a policy you already have.

## How yawast finds it

The [`http.csp`](/checks/#http.csp) check (Content-Security-Policy): Parses each page's Content-Security-Policy and evaluates it: inline script, eval, wildcards, bypassable allowlisted hosts, plugins, base-uri, nonce reuse, and syntax mistakes. It runs at the passive level.

## References

- [OWASP - Content Security Policy Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Content_Security_Policy_Cheat_Sheet.html)
- [Mitigate cross-site scripting with a strict CSP (web.dev)](https://web.dev/articles/strict-csp)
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
- [Content-Security-Policy Syntax Problems](/rules/http.csp.syntax/) (`http.csp.syntax`)
- [Content-Security-Policy Allows eval](/rules/http.csp.unsafe-eval/) (`http.csp.unsafe-eval`)
- [Content-Security-Policy Allows Inline Script](/rules/http.csp.unsafe-inline/) (`http.csp.unsafe-inline`)
- [Content-Security-Policy Allows Scripts From Any Host](/rules/http.csp.wildcard/) (`http.csp.wildcard`)

[All rules](/rules/) · [Suppressing a finding](/ci/#accepting-findings-ignore-rules)
{% endraw %}
