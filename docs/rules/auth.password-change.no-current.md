---
layout: doc
title: "Password Change Without the Current Password"
permalink: /rules/auth.password-change.no-current/
section: reference
rule: auth.password-change.no-current
description: "A form sets a new password for the signed-in account but has no field for the current one, so the application likely changes the password without proof that the person knows it."
---
<!-- Generated from the rule catalog by scripts/update-site-data.sh; edit internal/rules/catalog instead. -->
{% raw %}
<p class="rule-meta"><code>auth.password-change.no-current</code> <span class="badge sev-medium">medium</span> <a class="badge" href="https://cwe.mitre.org/data/definitions/620.html">CWE-620</a></p>

## What it means

A form sets a new password for the signed-in account but has no field for the current one, so the application likely changes the password without proof that the person knows it. Anyone who has the session for a moment (an unlocked computer, a stolen session cookie, cross-site scripting, a forged request where CSRF protection is weak) can take the account over for good, and lock its owner out. yawast found this from the form alone, without submitting it: registration forms and the one-time flows that rightly don't ask (a reset link, an invitation, a forced update after signing in) are left out. Confirm by changing a test account's password with a wrong or missing current password.

## How to fix it

Require the current password to change the password (and the email address, which leads to it through a reset), and check it on the server. Where the account has none (signed in through single sign-on), require recent authentication instead.

## How yawast finds it

The [`auth.password-change`](/checks/#auth.password-change) check (Password change without the current password): Finds forms that set a new password for the signed-in account with no field for the current one, from the forms the scan has seen (no requests of its own); registration and reset, invitation, and forced-update flows are left out. It runs at the passive level.

## References

- [OWASP ASVS - Password Security (V6.2.3)](https://github.com/OWASP/ASVS/blob/master/5.0/en/0x15-V6-Authentication.md)
- [CWE-620 - Unverified Password Change](https://cwe.mitre.org/data/definitions/620.html)
- [CWE-620](https://cwe.mitre.org/data/definitions/620.html)

## Related findings

- [Email Address Changed Without Re-Authentication](/rules/auth.email-change.no-reauth/) (`auth.email-change.no-reauth`)
- [No Way to Change the Password Found](/rules/auth.password-change.missing/) (`auth.password-change.missing`)

[All rules](/rules/) · [Suppressing a finding](/ci/#accepting-findings-ignore-rules)
{% endraw %}
