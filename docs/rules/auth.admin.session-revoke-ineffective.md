---
layout: doc
title: "Administrator's Session Revocation Doesn't End Sessions"
permalink: /rules/auth.admin.session-revoke-ineffective/
section: reference
rule: auth.admin.session-revoke-ineffective
description: "The user's page in the site's administration has a control that ends the user's sessions (\"Revoke sessions\", \"Log out everywhere\")."
---
<!-- Generated from the rule catalog by scripts/update-site-data.sh; edit internal/rules/catalog instead. -->
{% raw %}
<p class="rule-meta"><code>auth.admin.session-revoke-ineffective</code> <span class="badge sev-medium">medium</span> <a class="badge" href="https://cwe.mitre.org/data/definitions/613.html">CWE-613</a></p>

## What it means

The user's page in the site's administration has a control that ends the user's sessions ("Revoke sessions", "Log out everywhere"). The scan pressed it, as the administrator account it was given, on an account the scan registered, and a session that account had signed in was still signed in afterwards. An administrator who believes a compromised account's sessions are ended is wrong. OWASP ASVS asks that administrators be able to end a user's sessions (V7.4.5).

## How to fix it

Make the control revoke every session and token of the user on the server, not only those of one device or the current request.

## How yawast finds it

The [`auth.admin-sessions`](/checks/#auth.admin-sessions) check (Administrator ending a user's sessions): With register:, an inbox, and an account with role: admin, registers an account of its own, finds it in the site's administration, ends its sessions there and then disables it (or deletes it), and reports a session that survives either; and no way for an administrator to end a user's sessions. It runs at the intrusive level.

## References

- [OWASP ASVS 5.0 - V7.4.5](https://github.com/OWASP/ASVS/blob/v5.0.0/5.0/en/0x16-V7-Session-Management.md)
- [CWE-613](https://cwe.mitre.org/data/definitions/613.html)

## Related findings

- [No Way for an Administrator to End a User's Sessions](/rules/auth.admin.no-session-revoke/) (`auth.admin.no-session-revoke`)
- [Administrator Can Choose a User's Password](/rules/auth.admin.sets-user-password/) (`auth.admin.sets-user-password`)
- [Session Kept After an Administrator Disables the Account](/rules/auth.session.kept-after-disable/) (`auth.session.kept-after-disable`)

[All rules](/rules/) · [Suppressing a finding](/ci/#accepting-findings-ignore-rules)
{% endraw %}
