---
layout: doc
title: "Session Token Too Short to Be Unguessable"
permalink: /rules/auth.session.short/
section: reference
rule: auth.session.short
description: "The part of a session or token cookie that changes from one value to the next holds fewer than 64 bits: few enough that an attacker can try values until one is someone's session."
---
<!-- Generated from the rule catalog by scripts/update-site-data.sh; edit internal/rules/catalog instead. -->
{% raw %}
<p class="rule-meta"><code>auth.session.short</code> <span class="badge sev-medium">medium</span> <a class="badge" href="https://cwe.mitre.org/data/definitions/331.html">CWE-331</a></p>

## What it means

The part of a session or token cookie that changes from one value to the next holds fewer than 64 bits: few enough that an attacker can try values until one is someone's session.

## How to fix it

Make session IDs and tokens at least 128 bits (16 random bytes) from a cryptographically secure random generator.

## How yawast finds it

The [`auth.session-tokens`](/checks/#auth.session-tokens) check (Predictable session tokens): Collects twenty of each session or token cookie the site issues (to a new visitor, and, at --level intrusive, from forms with nothing to fill in) and reports values that are a counter, the time, a hash of either, or too short to be unguessable; and the same of forms' hidden anti-forgery tokens. It runs at the safe level.

## References

- [OWASP Session Management Cheat Sheet - Session ID Entropy](https://cheatsheetseries.owasp.org/cheatsheets/Session_Management_Cheat_Sheet.html#session-id-entropy)
- [CWE-331](https://cwe.mitre.org/data/definitions/331.html)

## Related findings

- [Predictable Session Token](/rules/auth.session.predictable/) (`auth.session.predictable`)
- [Session Token Under 128 Bits](/rules/auth.session.under-128-bits/) (`auth.session.under-128-bits`)
- [Predictable Anti-Forgery Token](/rules/http.csrf.weak-token/) (`http.csrf.weak-token`)

[All rules](/rules/) · [Suppressing a finding](/ci/#accepting-findings-ignore-rules)
{% endraw %}
