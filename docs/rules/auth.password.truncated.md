---
layout: doc
title: "Password Compared Only in Part"
permalink: /rules/auth.password.truncated/
section: reference
rule: auth.password.truncated
description: "The scan's account signed in with its password and an extra character added: the server compares only the start of what is typed (it truncates the password, or hashes it with an algorithm that does: bcrypt reads 72 bytes, and older DES crypt reads 8)."
---
<!-- Generated from the rule catalog by scripts/update-site-data.sh; edit internal/rules/catalog instead. -->
{% raw %}
<p class="rule-meta"><code>auth.password.truncated</code> <span class="badge sev-medium">medium</span> <a class="badge" href="https://cwe.mitre.org/data/definitions/521.html">CWE-521</a></p>

## What it means

The scan's account signed in with its password and an extra character added: the server compares only the start of what is typed (it truncates the password, or hashes it with an algorithm that does: bcrypt reads 72 bytes, and older DES crypt reads 8). Longer passwords then add no strength past that length, and users who believe theirs long are guessed at the length the server keeps. OWASP ASVS asks that the password be verified exactly as received, with no truncation (V6.2.8).

## How to fix it

Compare the whole password: pre-hash long passwords (with a keyed hash) before bcrypt, or use a password hash without a length limit (Argon2id, scrypt), and stop truncating the input.

## How yawast finds it

The [`auth.password-exact`](/checks/#auth.password-exact) check (Password compared exactly): Signs in as the scan's account with its password's case swapped, and with a character added, and reports either signing in (the server folds case, or compares only part of the password). Two wrong passwords for the scan's own account. It runs at the intrusive level.

## References

- [OWASP ASVS 5.0 - V6.2.8](https://github.com/OWASP/ASVS/blob/v5.0.0/5.0/en/0x15-V6-Authentication.md)
- [CWE-521](https://cwe.mitre.org/data/definitions/521.html)

## Related findings

- [Password Case Not Checked](/rules/auth.password.case-insensitive/) (`auth.password.case-insensitive`)

[All rules](/rules/) · [Suppressing a finding](/ci/#accepting-findings-ignore-rules)
{% endraw %}
