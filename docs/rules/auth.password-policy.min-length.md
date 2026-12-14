---
layout: doc
title: "Password Minimum Length Under 8 Characters"
permalink: /rules/auth.password-policy.min-length/
section: reference
rule: auth.password-policy.min-length
description: "The form takes passwords shorter than 8 characters."
---
<!-- Generated from the rule catalog by scripts/update-site-data.sh; edit internal/rules/catalog instead. -->
{% raw %}
<p class="rule-meta"><code>auth.password-policy.min-length</code> <span class="badge sev-medium">medium</span> <a class="badge" href="https://cwe.mitre.org/data/definitions/521.html">CWE-521</a></p>

## What it means

The form takes passwords shorter than 8 characters. NIST SP 800-63B-4 requires at least 8 even where a password is only one of the factors (and 15 where it is the only one). yawast typed passwords of every character type, of 4 to 64 characters, and the evidence gives the shortest the form took (4 means four or fewer).

## How to fix it

Require at least 15 characters where the password is the only factor, and at least 8 where a second factor is always required.

## How yawast finds it

The [`auth.password-policy`](/checks/#auth.password-policy) check (Password rules (NIST SP 800-63B)): Tries passwords on registration and password change forms in the headless browser (and, for registration at --level intrusive, on the server, without making an account) and reports rules NIST SP 800-63B-4 forbids: composition rules, short minimum or maximum lengths, refused characters, blocked paste, and security questions. It runs at the safe level.

## References

- [NIST SP 800-63B-4, 3.1.1.2 Password Verifiers](https://pages.nist.gov/800-63-4/sp800-63b.html#passwordver)
- [CWE-521](https://cwe.mitre.org/data/definitions/521.html)

## Related findings

- [Password Characters Refused](/rules/auth.password-policy.characters/) (`auth.password-policy.characters`)
- [Common Password Accepted](/rules/auth.password-policy.common/) (`auth.password-policy.common`)
- [Password Composition Rules](/rules/auth.password-policy.composition/) (`auth.password-policy.composition`)
- [Security Questions or Password Hints](/rules/auth.password-policy.kba/) (`auth.password-policy.kba`)
- [Password Maximum Length Under 64 Characters](/rules/auth.password-policy.max-length/) (`auth.password-policy.max-length`)
- [Password Minimum Length Under 15 Characters](/rules/auth.password-policy.min-length-single-factor/) (`auth.password-policy.min-length-single-factor`)
- [Pasting Passwords Blocked](/rules/auth.password-policy.password-managers/) (`auth.password-policy.password-managers`)
- [Password Minimum Length Under 12 Characters](/rules/auth.password-policy.pci-min-length/) (`auth.password-policy.pci-min-length`)

[All rules](/rules/) · [Suppressing a finding](/ci/#accepting-findings-ignore-rules)
{% endraw %}
