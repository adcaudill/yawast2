---
layout: doc
title: "Emailed Sign-in Code Works Twice"
permalink: /rules/auth.email-code.reusable/
section: reference
rule: auth.email-code.reusable
description: "A code the site emailed, and that had signed in once, signed in again in a new sign-in."
---
<!-- Generated from the rule catalog by scripts/update-site-data.sh; edit internal/rules/catalog instead. -->
{% raw %}
<p class="rule-meta"><code>auth.email-code.reusable</code> <span class="badge sev-medium">medium</span> <a class="badge" href="https://cwe.mitre.org/data/definitions/294.html">CWE-294</a></p>

## What it means

A code the site emailed, and that had signed in once, signed in again in a new sign-in. A code read later in the mailbox, in a log, or over a shoulder is still good.

## How to fix it

Void a code when it signs in, and all of an account's codes when a new one is sent.

## How yawast finds it

The [`auth.email-code`](/checks/#auth.email-code) check (Emailed sign-in codes): With an account the scan registered whose sign-in emails a code after the password: looks for the code in the site's answers; enters none, a wrong one, a used one, another sign-in's, and one a newer replaced; tries the password alone by other ways in; and enters thirty wrong codes at one prompt (or, where that ends the sign-in, at once, and over several sign-ins), then the emailed one. Needs register: and an inbox. It runs at the intrusive level.

## References

- [OWASP ASVS 5.0 - V6.5.1](https://github.com/OWASP/ASVS/blob/v5.0.0/5.0/en/0x15-V6-Authentication.md)
- [OWASP Multifactor Authentication Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Multifactor_Authentication_Cheat_Sheet.html)
- [CWE-294](https://cwe.mitre.org/data/definitions/294.html)

## Related findings

- [Emailed Sign-in Code in the Site's Own Answer](/rules/auth.email-code.in-response/) (`auth.email-code.in-response`)
- [No Limit on Guessing an Emailed Sign-in Code](/rules/auth.email-code.no-limit/) (`auth.email-code.no-limit`)
- [Emailed Sign-in Code Not Tied to Its Sign-in](/rules/auth.email-code.not-bound/) (`auth.email-code.not-bound`)
- [Emailed Code Works After a New One Is Sent](/rules/auth.email-code.superseded/) (`auth.email-code.superseded`)
- [Second-Factor Code Not Checked](/rules/auth.mfa.code-not-checked/) (`auth.mfa.code-not-checked`)
- [Limit on Wrong Codes Got Around](/rules/auth.mfa.limit-bypass/) (`auth.mfa.limit-bypass`)
- [Second Factor Not Asked For by Another Way In](/rules/auth.mfa.other-way-in/) (`auth.mfa.other-way-in`)

[All rules](/rules/) · [Suppressing a finding](/ci/#accepting-findings-ignore-rules)
{% endraw %}
