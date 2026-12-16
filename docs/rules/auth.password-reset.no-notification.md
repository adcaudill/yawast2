---
layout: doc
title: "No Notice That the Password Was Reset"
permalink: /rules/auth.password-reset.no-notification/
section: reference
rule: auth.password-reset.no-notification
description: "After a reset link set the account's password, no email told the account its password had been changed (the scan waited for one)."
---
<!-- Generated from the rule catalog by scripts/update-site-data.sh; edit internal/rules/catalog instead. -->
{% raw %}
<p class="rule-meta"><code>auth.password-reset.no-notification</code> <span class="badge sev-low">low</span> <a class="badge" href="https://cwe.mitre.org/data/definitions/778.html">CWE-778</a></p>

## What it means

After a reset link set the account's password, no email told the account its password had been changed (the scan waited for one). If someone else reset it, through a hijacked mailbox or a flaw, the user is never told. OWASP ASVS asks that users be notified after updates to authentication details, such as credential resets (V6.3.7).

## How to fix it

Email the account (and any other channel it has) when its password is reset or changed, with a way to report it wasn't them.

## How yawast finds it

The [`auth.password-reset`](/checks/#auth.password-reset) check (Password reset): Requests password resets for an account whose email the scan reads, with forged hosts and extra addresses, reads the links emailed, and, for accounts the scan registered, resets the password with old and used links, and with one link's submission sent several times at once, and asks for ten reset emails in a row. Needs an inbox (auth.inbox) and an account with an address there. It runs at the intrusive level.

## References

- [OWASP ASVS 5.0 - V6.3.7](https://github.com/OWASP/ASVS/blob/v5.0.0/5.0/en/0x15-V6-Authentication.md)
- [CWE-778](https://cwe.mitre.org/data/definitions/778.html)

## Related findings

- [Password Reset Link Over HTTP](/rules/auth.password-reset.http-link/) (`auth.password-reset.http-link`)
- [No Limit on Password Reset Emails](/rules/auth.password-reset.no-rate-limit/) (`auth.password-reset.no-rate-limit`)
- [Password Reset Link Sent to Another Address](/rules/auth.password-reset.other-address/) (`auth.password-reset.other-address`)
- [Password Reset Link Built From a Forged Host](/rules/auth.password-reset.poisoned/) (`auth.password-reset.poisoned`)
- [Sessions Survive a Password Reset](/rules/auth.password-reset.sessions-kept/) (`auth.password-reset.sessions-kept`)
- [Password Reset Token Sent to Another Site](/rules/auth.password-reset.token-leaked/) (`auth.password-reset.token-leaked`)
- [Older Password Reset Link Still Works](/rules/auth.password-reset.token-not-revoked/) (`auth.password-reset.token-not-revoked`)
- [Password Reset Link Used More Than Once at the Same Time](/rules/auth.password-reset.token-race/) (`auth.password-reset.token-race`)
- [Password Reset Link Works Twice](/rules/auth.password-reset.token-reusable/) (`auth.password-reset.token-reusable`)
- [Guessable Password Reset Token](/rules/auth.password-reset.weak-token/) (`auth.password-reset.weak-token`)

[All rules](/rules/) · [Suppressing a finding](/ci/#accepting-findings-ignore-rules)
{% endraw %}
