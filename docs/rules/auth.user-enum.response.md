---
layout: doc
title: "User Enumeration via Response Differences"
permalink: /rules/auth.user-enum.response/
section: reference
rule: auth.user-enum.response
description: "A login or password-reset form responds differently for existing and non-existing accounts (message, status, or page content), letting attackers build lists of valid usernames for password guessing and phishing."
---
<!-- Generated from the rule catalog by scripts/update-site-data.sh; edit internal/rules/catalog instead. -->
{% raw %}
<p class="rule-meta"><code>auth.user-enum.response</code> <span class="badge sev-medium">medium</span> <a class="badge" href="https://cwe.mitre.org/data/definitions/204.html">CWE-204</a></p>

## What it means

A login or password-reset form responds differently for existing and non-existing accounts (message, status, or page content), letting attackers build lists of valid usernames for password guessing and phishing.

## How to fix it

Return identical responses for existing and non-existing accounts, for example "If an account exists, a reset link has been sent."

## How yawast finds it

The [`auth.user-enum`](/checks/#auth.user-enum) check (User enumeration): Submits login and password-reset forms with likely and impossible usernames and compares responses and response times. It runs at the intrusive level.

## References

- [OWASP - Authentication Cheat Sheet (Authentication and Error Messages)](https://cheatsheetseries.owasp.org/cheatsheets/Authentication_Cheat_Sheet.html#authentication-and-error-messages)
- [CWE-204](https://cwe.mitre.org/data/definitions/204.html)

## Related findings

- [User Enumeration via Response Timing](/rules/auth.user-enum.timing/) (`auth.user-enum.timing`)

[All rules](/rules/) · [Suppressing a finding](/ci/#accepting-findings-ignore-rules)
{% endraw %}
