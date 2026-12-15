---
layout: doc
title: "Session Token Under 128 Bits"
permalink: /rules/auth.session.under-128-bits/
section: reference
rule: auth.session.under-128-bits
description: "The part of a session or token cookie that changes from one value to the next can hold at most between 64 and 127 bits (judged by its length and the characters it uses: the most it can hold, whatever generates it)."
---
<!-- Generated from the rule catalog by scripts/update-site-data.sh; edit internal/rules/catalog instead. -->
{% raw %}
<p class="rule-meta"><code>auth.session.under-128-bits</code> <span class="badge sev-low">low</span> <a class="badge" href="https://cwe.mitre.org/data/definitions/331.html">CWE-331</a></p>

## What it means

The part of a session or token cookie that changes from one value to the next can hold at most between 64 and 127 bits (judged by its length and the characters it uses: the most it can hold, whatever generates it). That is not guessable today, but it is under the 128 bits OWASP ASVS (V7.2.3) asks of session tokens, which leaves no margin for a generator weaker than it looks.

## How to fix it

Make session IDs and tokens at least 128 bits (16 random bytes) from a cryptographically secure random generator, encoded in full (32 hexadecimal characters, or 22 in base64).

## How yawast finds it

The [`auth.session-tokens`](/checks/#auth.session-tokens) check (Predictable session tokens): Collects twenty of each session or token cookie the site issues (to a new visitor, and, at --level intrusive, from forms with nothing to fill in) and reports values that are a counter, the time, a hash of either, or too short to be unguessable; and the same of forms' hidden anti-forgery tokens. It runs at the safe level.

## References

- [OWASP ASVS 5.0 - V7.2.3](https://github.com/OWASP/ASVS/blob/v5.0.0/5.0/en/0x16-V7-Session-Management.md)
- [OWASP Session Management Cheat Sheet - Session ID Entropy](https://cheatsheetseries.owasp.org/cheatsheets/Session_Management_Cheat_Sheet.html#session-id-entropy)
- [CWE-331](https://cwe.mitre.org/data/definitions/331.html)

## Related findings

- [Predictable Session Token](/rules/auth.session.predictable/) (`auth.session.predictable`)
- [Session Token Too Short to Be Unguessable](/rules/auth.session.short/) (`auth.session.short`)
- [Predictable Anti-Forgery Token](/rules/http.csrf.weak-token/) (`http.csrf.weak-token`)

[All rules](/rules/) · [Suppressing a finding](/ci/#accepting-findings-ignore-rules)
{% endraw %}
