---
layout: doc
title: "Password Maximum Length Under 64 Characters"
permalink: /rules/auth.password-policy.max-length/
section: reference
rule: auth.password-policy.max-length
description: "The form refuses passwords longer than a limit under 64 characters, or its password field cuts what is typed or pasted short (a maxlength): passphrases and password managers' long random passwords are refused, or silently shortened so the account's password isn't the one the user (or their password manager) has."
---
<!-- Generated from the rule catalog by scripts/update-site-data.sh; edit internal/rules/catalog instead. -->
{% raw %}
<p class="rule-meta"><code>auth.password-policy.max-length</code> <span class="badge sev-medium">medium</span> <a class="badge" href="https://cwe.mitre.org/data/definitions/521.html">CWE-521</a></p>

## What it means

The form refuses passwords longer than a limit under 64 characters, or its password field cuts what is typed or pasted short (a maxlength): passphrases and password managers' long random passwords are refused, or silently shortened so the account's password isn't the one the user (or their password manager) has. NIST SP 800-63B-4 says verifiers SHOULD permit at least 64 characters and SHALL verify the entire password, never a truncated one.

## How to fix it

Accept at least 64 characters (hashing makes the length stored the same), remove maxlength attributes from password fields, and never truncate a password before hashing (bcrypt uses only 72 bytes: hash it with a pre-hash, or use Argon2 or scrypt).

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
- [Password Minimum Length Under 8 Characters](/rules/auth.password-policy.min-length/) (`auth.password-policy.min-length`)
- [Password Minimum Length Under 15 Characters](/rules/auth.password-policy.min-length-single-factor/) (`auth.password-policy.min-length-single-factor`)
- [Pasting Passwords Blocked](/rules/auth.password-policy.password-managers/) (`auth.password-policy.password-managers`)
- [Password Minimum Length Under 12 Characters](/rules/auth.password-policy.pci-min-length/) (`auth.password-policy.pci-min-length`)

[All rules](/rules/) · [Suppressing a finding](/ci/#accepting-findings-ignore-rules)
{% endraw %}
