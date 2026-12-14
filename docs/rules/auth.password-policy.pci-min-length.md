---
layout: doc
title: "Password Minimum Length Under 12 Characters"
permalink: /rules/auth.password-policy.pci-min-length/
section: reference
rule: auth.password-policy.pci-min-length
description: "The form takes passwords of 8 to 11 characters."
---
<!-- Generated from the rule catalog by scripts/update-site-data.sh; edit internal/rules/catalog instead. -->
{% raw %}
<p class="rule-meta"><code>auth.password-policy.pci-min-length</code> <span class="badge sev-low">low</span> <a class="badge" href="https://cwe.mitre.org/data/definitions/521.html">CWE-521</a></p>

## What it means

The form takes passwords of 8 to 11 characters. PCI DSS (requirement 8.3.6) requires at least 12 characters for accounts with access to cardholder data or the systems around it (8 only where a system can't take 12). yawast typed passwords of every character type, and the evidence gives the shortest the form took.

## How to fix it

Require at least 12 characters (better, 15, as NIST SP 800-63B-4 asks where a password is the only factor).

## How yawast finds it

The [`auth.password-policy`](/checks/#auth.password-policy) check (Password rules (NIST SP 800-63B)): Tries passwords on registration and password change forms in the headless browser (and, for registration at --level intrusive, on the server, without making an account) and reports rules NIST SP 800-63B-4 forbids: composition rules, short minimum or maximum lengths, refused characters, blocked paste, and security questions. It runs at the safe level.

## References

- [PCI DSS v4.0.1 - Requirement 8.3.6](https://www.pcisecuritystandards.org/document_library/)
- [CWE-521](https://cwe.mitre.org/data/definitions/521.html)

## Related findings

- [Password Characters Refused](/rules/auth.password-policy.characters/) (`auth.password-policy.characters`)
- [Common Password Accepted](/rules/auth.password-policy.common/) (`auth.password-policy.common`)
- [Password Composition Rules](/rules/auth.password-policy.composition/) (`auth.password-policy.composition`)
- [Security Questions or Password Hints](/rules/auth.password-policy.kba/) (`auth.password-policy.kba`)
- [Password Maximum Length Under 64 Characters](/rules/auth.password-policy.max-length/) (`auth.password-policy.max-length`)
- [Password Minimum Length Under 8 Characters](/rules/auth.password-policy.min-length/) (`auth.password-policy.min-length`)
- [Password Minimum Length Under 15 Characters](/rules/auth.password-policy.min-length-single-factor/) (`auth.password-policy.min-length-single-factor`)
- [Pasting Passwords Blocked](/rules/auth.password-policy.password-managers/) (`auth.password-policy.password-managers`)

[All rules](/rules/) · [Suppressing a finding](/ci/#accepting-findings-ignore-rules)
{% endraw %}
