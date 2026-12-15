---
layout: doc
title: "Predictable Anti-Forgery Token"
permalink: /rules/http.csrf.weak-token/
section: reference
rule: http.csrf.weak-token
description: "A form's hidden anti-forgery (CSRF) token, read from twenty fresh visits, follows a pattern: a counter, the time, a hash of either, or too few bits (under 64) to be unguessable."
---
<!-- Generated from the rule catalog by scripts/update-site-data.sh; edit internal/rules/catalog instead. -->
{% raw %}
<p class="rule-meta"><code>http.csrf.weak-token</code> <span class="badge sev-medium">medium</span> <a class="badge" href="https://cwe.mitre.org/data/definitions/330.html">CWE-330</a> <a class="badge" href="https://cwe.mitre.org/data/definitions/352.html">CWE-352</a></p>

## What it means

A form's hidden anti-forgery (CSRF) token, read from twenty fresh visits, follows a pattern: a counter, the time, a hash of either, or too few bits (under 64) to be unguessable. A token an attacker can predict for their victim protects nothing: the forged request carries it.

## How to fix it

Make anti-forgery tokens of at least 128 bits from a cryptographically secure random generator (the framework's own CSRF protection does), tied to the user's session.

## How yawast finds it

The [`auth.session-tokens`](/checks/#auth.session-tokens) check (Predictable session tokens): Collects twenty of each session or token cookie the site issues (to a new visitor, and, at --level intrusive, from forms with nothing to fill in) and reports values that are a counter, the time, a hash of either, or too short to be unguessable; and the same of forms' hidden anti-forgery tokens. It runs at the safe level.

## References

- [OWASP ASVS 5.0 - V11.5.1](https://github.com/OWASP/ASVS/blob/v5.0.0/5.0/en/0x20-V11-Cryptography.md)
- [OWASP Cross-Site Request Forgery Prevention Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Cross-Site_Request_Forgery_Prevention_Cheat_Sheet.html)
- [CWE-330](https://cwe.mitre.org/data/definitions/330.html)
- [CWE-352](https://cwe.mitre.org/data/definitions/352.html)

## Related findings

- [Predictable Session Token](/rules/auth.session.predictable/) (`auth.session.predictable`)
- [Session Token Too Short to Be Unguessable](/rules/auth.session.short/) (`auth.session.short`)
- [Session Token Under 128 Bits](/rules/auth.session.under-128-bits/) (`auth.session.under-128-bits`)

[All rules](/rules/) · [Suppressing a finding](/ci/#accepting-findings-ignore-rules)
{% endraw %}
