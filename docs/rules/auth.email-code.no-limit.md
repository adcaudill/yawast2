---
layout: doc
title: "No Limit on Guessing an Emailed Sign-in Code"
permalink: /rules/auth.email-code.no-limit/
section: reference
rule: auth.email-code.no-limit
description: "In one sign-in, after the password, thirty wrong codes were entered at the prompt for the code the site emails, then the emailed one signed in: nothing stops guessing it."
---
<!-- Generated from the rule catalog by scripts/update-site-data.sh; edit internal/rules/catalog instead. -->
{% raw %}
<p class="rule-meta"><code>auth.email-code.no-limit</code> <span class="badge sev-high">high</span> <a class="badge" href="https://cwe.mitre.org/data/definitions/307.html">CWE-307</a></p>

## What it means

In one sign-in, after the password, thirty wrong codes were entered at the prompt for the code the site emails, then the emailed one signed in: nothing stops guessing it. A six-digit code is a million guesses, which take minutes; whoever has the password (leaked, reused, or guessed) gets past the second factor by trying codes until one works.

## How to fix it

Allow a few wrong codes (five, say) per code sent, then void it and make the user sign in again; limit codes sent per account; and let a code work once, for minutes at most.

## How yawast finds it

The [`auth.email-code`](/checks/#auth.email-code) check (Emailed sign-in codes): With an account the scan registered whose sign-in emails a code after the password: enters thirty wrong codes at one code prompt, then the emailed one, and reports it signing in (nothing limits guessing the code). Needs register: and an inbox. It runs at the intrusive level.

## References

- [OWASP - Multifactor Authentication Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Multifactor_Authentication_Cheat_Sheet.html)
- [CWE-307](https://cwe.mitre.org/data/definitions/307.html)

[All rules](/rules/) · [Suppressing a finding](/ci/#accepting-findings-ignore-rules)
{% endraw %}
