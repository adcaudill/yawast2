---
layout: doc
title: "Email Address Changed Without Re-Authentication"
permalink: /rules/auth.email-change.no-reauth/
section: reference
rule: auth.email-change.no-reauth
description: "A form on the account's settings holds the account's email address, for changing it, and asks for no password."
---
<!-- Generated from the rule catalog by scripts/update-site-data.sh; edit internal/rules/catalog instead. -->
{% raw %}
<p class="rule-meta"><code>auth.email-change.no-reauth</code> <span class="badge sev-low">low</span> <a class="badge" href="https://cwe.mitre.org/data/definitions/620.html">CWE-620</a> <a class="badge" href="https://cwe.mitre.org/data/definitions/306.html">CWE-306</a></p>

## What it means

A form on the account's settings holds the account's email address, for changing it, and asks for no password. Whoever has the session (a stolen cookie, an unlocked computer, an XSS flaw) can then point the account's email elsewhere and take it over with a password reset. OWASP ASVS asks for full re-authentication before changing what authentication depends on, the email address included (V7.5.1). Tentative: the site may confirm the change by email, or ask again on a later step.

## How to fix it

Ask for the current password (and a second factor, where there is one) before changing the email address or phone number, and notify the old address of the change.

## How yawast finds it

The [`auth.password-change`](/checks/#auth.password-change) check (Password change without the current password): Finds forms that set a new password for the signed-in account with no field for the current one, from the forms the scan has seen (no requests of its own); registration and reset, invitation, and forced-update flows are left out. It runs at the passive level.

## References

- [OWASP ASVS 5.0 - V7.5.1](https://github.com/OWASP/ASVS/blob/v5.0.0/5.0/en/0x16-V7-Session-Management.md)
- [CWE-620](https://cwe.mitre.org/data/definitions/620.html)
- [CWE-306](https://cwe.mitre.org/data/definitions/306.html)

## Related findings

- [No Way to Change the Password Found](/rules/auth.password-change.missing/) (`auth.password-change.missing`)
- [Password Change Without the Current Password](/rules/auth.password-change.no-current/) (`auth.password-change.no-current`)

[All rules](/rules/) · [Suppressing a finding](/ci/#accepting-findings-ignore-rules)
{% endraw %}
