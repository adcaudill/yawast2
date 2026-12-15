---
layout: doc
title: "Administrator Can Choose a User's Password"
permalink: /rules/auth.admin.sets-user-password/
section: reference
rule: auth.admin.sets-user-password
description: "The administration's page for a user (an account the scan registered) has a field where the administrator chooses the user's password."
---
<!-- Generated from the rule catalog by scripts/update-site-data.sh; edit internal/rules/catalog instead. -->
{% raw %}
<p class="rule-meta"><code>auth.admin.sets-user-password</code> <span class="badge sev-low">low</span> <a class="badge" href="https://cwe.mitre.org/data/definitions/266.html">CWE-266</a></p>

## What it means

The administration's page for a user (an account the scan registered) has a field where the administrator chooses the user's password. An administrator, or someone with an administrator's session, can then sign in as any user and act in their name. OWASP ASVS asks that administrators be able to start a user's password reset, but not choose or change the password (V6.4.6).

## How to fix it

Replace the field with a control that sends the user a reset link, so only the user chooses the new password.

## How yawast finds it

The [`auth.admin-sessions`](/checks/#auth.admin-sessions) check (Administrator ending a user's sessions): With register:, an inbox, and an account with role: admin, registers an account of its own, finds it in the site's administration, ends its sessions there and then disables it (or deletes it), and reports a session that survives either; and no way for an administrator to end a user's sessions. It runs at the intrusive level.

## References

- [OWASP ASVS 5.0 - V6.4.6](https://github.com/OWASP/ASVS/blob/v5.0.0/5.0/en/0x15-V6-Authentication.md)
- [CWE-266](https://cwe.mitre.org/data/definitions/266.html)

## Related findings

- [No Way for an Administrator to End a User's Sessions](/rules/auth.admin.no-session-revoke/) (`auth.admin.no-session-revoke`)
- [Administrator's Session Revocation Doesn't End Sessions](/rules/auth.admin.session-revoke-ineffective/) (`auth.admin.session-revoke-ineffective`)
- [Session Kept After an Administrator Disables the Account](/rules/auth.session.kept-after-disable/) (`auth.session.kept-after-disable`)

[All rules](/rules/) · [Suppressing a finding](/ci/#accepting-findings-ignore-rules)
{% endraw %}
