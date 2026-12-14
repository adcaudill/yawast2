---
layout: doc
title: "Common Password Accepted"
permalink: /rules/auth.password-policy.common/
section: reference
rule: auth.password-policy.common
description: "Registration takes one of the most common passwords, one found in every list of breached passwords (such as \"password\" or \"Password1!\"), that fits the form's own rules: the server checks new passwords against no blocklist."
---
<!-- Generated from the rule catalog by scripts/update-site-data.sh; edit internal/rules/catalog instead. -->
{% raw %}
<p class="rule-meta"><code>auth.password-policy.common</code> <span class="badge sev-medium">medium</span> <a class="badge" href="https://cwe.mitre.org/data/definitions/521.html">CWE-521</a></p>

## What it means

Registration takes one of the most common passwords, one found in every list of breached passwords (such as "password" or "Password1!"), that fits the form's own rules: the server checks new passwords against no blocklist. Attackers try exactly these first, in credential stuffing and password spraying, so accounts given them fall quickly. NIST SP 800-63B and OWASP ASVS (V6.2.4, V6.2.12) require new passwords to be checked against lists of common and breached ones. yawast tests it on the server at --level intrusive, with one field spoiled so no account is made.

## How to fix it

Check new and changed passwords against a blocklist of common and breached passwords: at least the most common 3,000 that meet your rules, or the Have I Been Pwned Pwned Passwords range API (k-anonymity: only the first five characters of the password's SHA-1 hash leave the server), and say why a password was refused.

## How yawast finds it

The [`auth.password-policy`](/checks/#auth.password-policy) check (Password rules (NIST SP 800-63B)): Tries passwords on registration and password change forms in the headless browser (and, for registration at --level intrusive, on the server, without making an account) and reports rules NIST SP 800-63B-4 forbids: composition rules, short minimum or maximum lengths, refused characters, blocked paste, and security questions. It runs at the safe level.

## References

- [NIST SP 800-63B-4 - Password Verifiers](https://pages.nist.gov/800-63-4/sp800-63b.html#passwordver)
- [OWASP ASVS 5.0 - V6.2 Password Security](https://github.com/OWASP/ASVS/blob/v5.0.0/5.0/en/0x15-V6-Authentication.md)
- [Have I Been Pwned - Pwned Passwords](https://haveibeenpwned.com/Passwords)
- [CWE-521](https://cwe.mitre.org/data/definitions/521.html)

## Related findings

- [Password Characters Refused](/rules/auth.password-policy.characters/) (`auth.password-policy.characters`)
- [Password Composition Rules](/rules/auth.password-policy.composition/) (`auth.password-policy.composition`)
- [Security Questions or Password Hints](/rules/auth.password-policy.kba/) (`auth.password-policy.kba`)
- [Password Maximum Length Under 64 Characters](/rules/auth.password-policy.max-length/) (`auth.password-policy.max-length`)
- [Password Minimum Length Under 8 Characters](/rules/auth.password-policy.min-length/) (`auth.password-policy.min-length`)
- [Password Minimum Length Under 15 Characters](/rules/auth.password-policy.min-length-single-factor/) (`auth.password-policy.min-length-single-factor`)
- [Pasting Passwords Blocked](/rules/auth.password-policy.password-managers/) (`auth.password-policy.password-managers`)
- [Password Minimum Length Under 12 Characters](/rules/auth.password-policy.pci-min-length/) (`auth.password-policy.pci-min-length`)

[All rules](/rules/) · [Suppressing a finding](/ci/#accepting-findings-ignore-rules)
{% endraw %}
