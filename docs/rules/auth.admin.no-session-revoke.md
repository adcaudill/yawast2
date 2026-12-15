---
layout: doc
title: "No Way for an Administrator to End a User's Sessions"
permalink: /rules/auth.admin.no-session-revoke/
section: reference
rule: auth.admin.no-session-revoke
description: "The user's page in the site's administration, opened by the administrator account the scan was given for an account the scan registered, has no control that ends the user's sessions."
---
<!-- Generated from the rule catalog by scripts/update-site-data.sh; edit internal/rules/catalog instead. -->
{% raw %}
<p class="rule-meta"><code>auth.admin.no-session-revoke</code> <span class="badge sev-low">low</span> <a class="badge" href="https://cwe.mitre.org/data/definitions/613.html">CWE-613</a></p>

## What it means

The user's page in the site's administration, opened by the administrator account the scan was given for an account the scan registered, has no control that ends the user's sessions. When an account is compromised, its sessions then last until they expire (or the account is disabled, if that ends them). OWASP ASVS asks that administrators be able to end the sessions of one user or of all (V7.4.5). Tentative: the control may be elsewhere.

## How to fix it

Give administrators a way to revoke a user's sessions and tokens, and to revoke everyone's.

## How yawast finds it

The [`auth.admin-sessions`](/checks/#auth.admin-sessions) check (Administrator ending a user's sessions): With register:, an inbox, and an account with role: admin, registers an account of its own, finds it in the site's administration, ends its sessions there and then disables it (or deletes it), and reports a session that survives either; and no way for an administrator to end a user's sessions. It runs at the intrusive level.

## References

- [OWASP ASVS 5.0 - V7.4.5](https://github.com/OWASP/ASVS/blob/v5.0.0/5.0/en/0x16-V7-Session-Management.md)
- [CWE-613](https://cwe.mitre.org/data/definitions/613.html)

## Related findings

- [Administrator's Session Revocation Doesn't End Sessions](/rules/auth.admin.session-revoke-ineffective/) (`auth.admin.session-revoke-ineffective`)
- [Administrator Can Choose a User's Password](/rules/auth.admin.sets-user-password/) (`auth.admin.sets-user-password`)
- [Session Kept After an Administrator Disables the Account](/rules/auth.session.kept-after-disable/) (`auth.session.kept-after-disable`)

[All rules](/rules/) · [Suppressing a finding](/ci/#accepting-findings-ignore-rules)
{% endraw %}
