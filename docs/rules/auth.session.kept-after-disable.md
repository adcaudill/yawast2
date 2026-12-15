---
layout: doc
title: "Session Kept After an Administrator Disables the Account"
permalink: /rules/auth.session.kept-after-disable/
section: reference
rule: auth.session.kept-after-disable
description: "The scan registered an account and signed it in, then, as the administrator account it was given, found the account in the site's administration and disabled it (locked, deactivated, suspended, blocked; or deleted it, with no way to disable it)."
---
<!-- Generated from the rule catalog by scripts/update-site-data.sh; edit internal/rules/catalog instead. -->
{% raw %}
<p class="rule-meta"><code>auth.session.kept-after-disable</code> <span class="badge sev-medium">medium</span> <a class="badge" href="https://cwe.mitre.org/data/definitions/613.html">CWE-613</a></p>

## What it means

The scan registered an account and signed it in, then, as the administrator account it was given, found the account in the site's administration and disabled it (locked, deactivated, suspended, blocked; or deleted it, with no way to disable it). Afterwards the account no longer signed in, but its session was still signed in. Disabling the account of someone who left, or of an attacker, then doesn't stop a session already open. OWASP ASVS asks that disabling or deleting an account end its active sessions (V7.4.2).

## How to fix it

When an account is disabled or deleted, revoke all of its sessions and tokens, or check on each request that the session's account is active.

## How yawast finds it

The [`auth.admin-sessions`](/checks/#auth.admin-sessions) check (Administrator ending a user's sessions): With register:, an inbox, and an account with role: admin, registers an account of its own, finds it in the site's administration, ends its sessions there and then disables it (or deletes it), and reports a session that survives either; and no way for an administrator to end a user's sessions. It runs at the intrusive level.

## References

- [OWASP ASVS 5.0 - V7.4.2](https://github.com/OWASP/ASVS/blob/v5.0.0/5.0/en/0x16-V7-Session-Management.md)
- [CWE-613](https://cwe.mitre.org/data/definitions/613.html)

## Related findings

- [No Way for an Administrator to End a User's Sessions](/rules/auth.admin.no-session-revoke/) (`auth.admin.no-session-revoke`)
- [Administrator's Session Revocation Doesn't End Sessions](/rules/auth.admin.session-revoke-ineffective/) (`auth.admin.session-revoke-ineffective`)
- [Administrator Can Choose a User's Password](/rules/auth.admin.sets-user-password/) (`auth.admin.sets-user-password`)

[All rules](/rules/) · [Suppressing a finding](/ci/#accepting-findings-ignore-rules)
{% endraw %}
