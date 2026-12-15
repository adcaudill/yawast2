---
layout: doc
title: "Predictable Session Token"
permalink: /rules/auth.session.predictable/
section: reference
rule: auth.session.predictable
description: "A session or token cookie is made in a way anyone can work out: each value is a counter, the time it was issued, or a hash (MD5, SHA-1, SHA-256) of a counter or of the time."
---
<!-- Generated from the rule catalog by scripts/update-site-data.sh; edit internal/rules/catalog instead. -->
{% raw %}
<p class="rule-meta"><code>auth.session.predictable</code> <span class="badge sev-high">high</span> <a class="badge" href="https://cwe.mitre.org/data/definitions/330.html">CWE-330</a> <a class="badge" href="https://cwe.mitre.org/data/definitions/341.html">CWE-341</a></p>

## What it means

A session or token cookie is made in a way anyone can work out: each value is a counter, the time it was issued, or a hash (MD5, SHA-1, SHA-256) of a counter or of the time. Seeing one value, or none, an attacker can work out the values issued to other people and use them, taking over their sessions without their passwords.

## How to fix it

Make session IDs and tokens with a cryptographically secure random generator, at least 128 bits (16 random bytes) long, as frameworks' own session handling does (PHP's session_start, random_bytes; Java's SecureRandom; Python's secrets.token_urlsafe). Hashing a predictable value doesn't make it unpredictable.

## How yawast finds it

The [`auth.session-tokens`](/checks/#auth.session-tokens) check (Predictable session tokens): Collects twenty of each session or token cookie the site issues (to a new visitor, and, at --level intrusive, from forms with nothing to fill in) and reports values that are a counter, the time, a hash of either, or too short to be unguessable; and the same of forms' hidden anti-forgery tokens. It runs at the safe level.

## References

- [OWASP Session Management Cheat Sheet - Session ID Entropy](https://cheatsheetseries.owasp.org/cheatsheets/Session_Management_Cheat_Sheet.html#session-id-entropy)
- [CWE-330 - Use of Insufficiently Random Values](https://cwe.mitre.org/data/definitions/330.html)
- [CWE-330](https://cwe.mitre.org/data/definitions/330.html)
- [CWE-341](https://cwe.mitre.org/data/definitions/341.html)

## Related findings

- [Session Token Too Short to Be Unguessable](/rules/auth.session.short/) (`auth.session.short`)
- [Session Token Under 128 Bits](/rules/auth.session.under-128-bits/) (`auth.session.under-128-bits`)
- [Predictable Anti-Forgery Token](/rules/http.csrf.weak-token/) (`http.csrf.weak-token`)

[All rules](/rules/) · [Suppressing a finding](/ci/#accepting-findings-ignore-rules)
{% endraw %}
