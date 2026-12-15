---
layout: doc
title: "No Way to Change the Password Found"
permalink: /rules/auth.password-change.missing/
section: reference
rule: auth.password-change.missing
description: "A signed-in scan found no form that sets a new password for the account (registration and reset forms aside)."
---
<!-- Generated from the rule catalog by scripts/update-site-data.sh; edit internal/rules/catalog instead. -->
{% raw %}
<p class="rule-meta"><code>auth.password-change.missing</code> <span class="badge sev-info">info</span> <a class="badge" href="https://cwe.mitre.org/data/definitions/620.html">CWE-620</a></p>

## What it means

A signed-in scan found no form that sets a new password for the account (registration and reset forms aside). Users who can't change their password keep one they know has leaked, or reset it by email every time. OWASP ASVS asks that users can change their password (V6.2.2). Tentative: the form may be on a page the crawl didn't reach, or drawn by a script.

## How to fix it

Offer a password change, in the account's settings, asking for the current password and the new one.

## How yawast finds it

The [`auth.password-change`](/checks/#auth.password-change) check (Password change without the current password): Finds forms that set a new password for the signed-in account with no field for the current one, from the forms the scan has seen (no requests of its own); registration and reset, invitation, and forced-update flows are left out. It runs at the passive level.

## References

- [OWASP ASVS 5.0 - V6.2.2](https://github.com/OWASP/ASVS/blob/v5.0.0/5.0/en/0x15-V6-Authentication.md)
- [CWE-620](https://cwe.mitre.org/data/definitions/620.html)

## Related findings

- [Email Address Changed Without Re-Authentication](/rules/auth.email-change.no-reauth/) (`auth.email-change.no-reauth`)
- [Password Change Without the Current Password](/rules/auth.password-change.no-current/) (`auth.password-change.no-current`)

[All rules](/rules/) · [Suppressing a finding](/ci/#accepting-findings-ignore-rules)
{% endraw %}
