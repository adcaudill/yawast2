---
layout: doc
title: "Password Case Not Checked"
permalink: /rules/auth.password.case-insensitive/
section: reference
rule: auth.password.case-insensitive
description: "The scan's account signed in with its password's letters' case swapped: the server folds case before comparing (or stores the password folded), so \"Secret\" and \"sECRET\" are the same password."
---
<!-- Generated from the rule catalog by scripts/update-site-data.sh; edit internal/rules/catalog instead. -->
{% raw %}
<p class="rule-meta"><code>auth.password.case-insensitive</code> <span class="badge sev-medium">medium</span> <a class="badge" href="https://cwe.mitre.org/data/definitions/178.html">CWE-178</a> <a class="badge" href="https://cwe.mitre.org/data/definitions/521.html">CWE-521</a></p>

## What it means

The scan's account signed in with its password's letters' case swapped: the server folds case before comparing (or stores the password folded), so "Secret" and "sECRET" are the same password. Every letter then counts for half as much, and the passwords an attacker must try fall by a factor of two for each letter. OWASP ASVS asks that the password be verified exactly as received (V6.2.8).

## How to fix it

Hash and compare the password exactly as the user typed it, with no case change, trimming, or truncation; rehash existing passwords as users next sign in.

## How yawast finds it

The [`auth.password-exact`](/checks/#auth.password-exact) check (Password compared exactly): Signs in as the scan's account with its password's case swapped, and with a character added, and reports either signing in (the server folds case, or compares only part of the password). Two wrong passwords for the scan's own account. It runs at the intrusive level.

## References

- [OWASP ASVS 5.0 - V6.2.8](https://github.com/OWASP/ASVS/blob/v5.0.0/5.0/en/0x15-V6-Authentication.md)
- [CWE-178](https://cwe.mitre.org/data/definitions/178.html)
- [CWE-521](https://cwe.mitre.org/data/definitions/521.html)

## Related findings

- [Password Compared Only in Part](/rules/auth.password.truncated/) (`auth.password.truncated`)

[All rules](/rules/) · [Suppressing a finding](/ci/#accepting-findings-ignore-rules)
{% endraw %}
