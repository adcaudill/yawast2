---
layout: doc
title: "Password Composition Rules"
permalink: /rules/auth.password-policy.composition/
section: reference
rule: auth.password-policy.composition
description: "The form requires a mixture of character types (an uppercase letter, a digit, a symbol), or refuses a password of one type."
---
<!-- Generated from the rule catalog by scripts/update-site-data.sh; edit internal/rules/catalog instead. -->
{% raw %}
<p class="rule-meta"><code>auth.password-policy.composition</code> <span class="badge sev-medium">medium</span> <a class="badge" href="https://cwe.mitre.org/data/definitions/521.html">CWE-521</a></p>

## What it means

The form requires a mixture of character types (an uppercase letter, a digit, a symbol), or refuses a password of one type. NIST SP 800-63B-4 says verifiers SHALL NOT impose composition rules: they push people to predictable patterns (Password1!) that attackers try first, without making passwords harder to guess, and turn away long passphrases. yawast typed passwords into the form in a browser: one of lowercase letters alone (24 characters) was refused, and one with the types it names was taken. The evidence says whether the page, the server, or both refused it, and the message shown.

## How to fix it

Drop the character-type requirements. Require length instead (at least 15 characters where the password is the only factor, 8 with a second factor), check new passwords against a blocklist of common and breached passwords, and offer a strength meter as guidance.

## How yawast finds it

The [`auth.password-policy`](/checks/#auth.password-policy) check (Password rules (NIST SP 800-63B)): Tries passwords on registration and password change forms in the headless browser (and, for registration at --level intrusive, on the server, without making an account) and reports rules NIST SP 800-63B-4 forbids: composition rules, short minimum or maximum lengths, refused characters, blocked paste, and security questions. It runs at the safe level.

## References

- [NIST SP 800-63B-4, 3.1.1.2 Password Verifiers](https://pages.nist.gov/800-63-4/sp800-63b.html#passwordver)
- [CWE-521](https://cwe.mitre.org/data/definitions/521.html)

## Related findings

- [Password Characters Refused](/rules/auth.password-policy.characters/) (`auth.password-policy.characters`)
- [Common Password Accepted](/rules/auth.password-policy.common/) (`auth.password-policy.common`)
- [Security Questions or Password Hints](/rules/auth.password-policy.kba/) (`auth.password-policy.kba`)
- [Password Maximum Length Under 64 Characters](/rules/auth.password-policy.max-length/) (`auth.password-policy.max-length`)
- [Password Minimum Length Under 8 Characters](/rules/auth.password-policy.min-length/) (`auth.password-policy.min-length`)
- [Password Minimum Length Under 15 Characters](/rules/auth.password-policy.min-length-single-factor/) (`auth.password-policy.min-length-single-factor`)
- [Pasting Passwords Blocked](/rules/auth.password-policy.password-managers/) (`auth.password-policy.password-managers`)
- [Password Minimum Length Under 12 Characters](/rules/auth.password-policy.pci-min-length/) (`auth.password-policy.pci-min-length`)

[All rules](/rules/) · [Suppressing a finding](/ci/#accepting-findings-ignore-rules)
{% endraw %}
