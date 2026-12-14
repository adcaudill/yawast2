---
layout: doc
title: "Pasting Passwords Blocked"
permalink: /rules/auth.password-policy.password-managers/
section: reference
rule: auth.password-policy.password-managers
description: "The password field cancels pasting."
---
<!-- Generated from the rule catalog by scripts/update-site-data.sh; edit internal/rules/catalog instead. -->
{% raw %}
<p class="rule-meta"><code>auth.password-policy.password-managers</code> <span class="badge sev-low">low</span> <a class="badge" href="https://cwe.mitre.org/data/definitions/521.html">CWE-521</a></p>

## What it means

The password field cancels pasting. NIST SP 800-63B-4 says verifiers SHALL allow password managers and autofill, and SHOULD permit paste, for password managers that can't fill the field: blocking it pushes people to short passwords they can type, and reuse.

## How to fix it

Allow paste (remove the onpaste handler or the paste event listener that cancels it), and mark password fields autocomplete="new-password" (or "current-password" where the current one is asked for).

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
- [Password Minimum Length Under 8 Characters](/rules/auth.password-policy.min-length/) (`auth.password-policy.min-length`)
- [Password Minimum Length Under 15 Characters](/rules/auth.password-policy.min-length-single-factor/) (`auth.password-policy.min-length-single-factor`)
- [Password Minimum Length Under 12 Characters](/rules/auth.password-policy.pci-min-length/) (`auth.password-policy.pci-min-length`)

[All rules](/rules/) · [Suppressing a finding](/ci/#accepting-findings-ignore-rules)
{% endraw %}
