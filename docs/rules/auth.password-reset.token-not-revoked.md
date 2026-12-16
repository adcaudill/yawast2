---
layout: doc
title: "Older Password Reset Link Still Works"
permalink: /rules/auth.password-reset.token-not-revoked/
section: reference
rule: auth.password-reset.token-not-revoked
description: "A reset link set the account's password after a newer reset link had been emailed."
---
<!-- Generated from the rule catalog by scripts/update-site-data.sh; edit internal/rules/catalog instead. -->
{% raw %}
<p class="rule-meta"><code>auth.password-reset.token-not-revoked</code> <span class="badge sev-low">low</span> <a class="badge" href="https://cwe.mitre.org/data/definitions/640.html">CWE-640</a></p>

## What it means

A reset link set the account's password after a newer reset link had been emailed. Every link the site has sent stays usable until it expires, so a link in an old email, a forwarded message, or a mailbox read later still resets the password.

## How to fix it

Keep only the newest reset token for an account: issuing one revokes the others. Also revoke them all when the password changes.

## How yawast finds it

The [`auth.password-reset`](/checks/#auth.password-reset) check (Password reset): Requests password resets for an account whose email the scan reads, with forged hosts and extra addresses, reads the links emailed, and, for accounts the scan registered, resets the password with old and used links, and with one link's submission sent several times at once, and asks for ten reset emails in a row. Needs an inbox (auth.inbox) and an account with an address there. It runs at the intrusive level.

## References

- [OWASP Forgot Password Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Forgot_Password_Cheat_Sheet.html)
- [CWE-640](https://cwe.mitre.org/data/definitions/640.html)

## Related findings

- [Password Reset Link Over HTTP](/rules/auth.password-reset.http-link/) (`auth.password-reset.http-link`)
- [No Notice That the Password Was Reset](/rules/auth.password-reset.no-notification/) (`auth.password-reset.no-notification`)
- [No Limit on Password Reset Emails](/rules/auth.password-reset.no-rate-limit/) (`auth.password-reset.no-rate-limit`)
- [Password Reset Link Sent to Another Address](/rules/auth.password-reset.other-address/) (`auth.password-reset.other-address`)
- [Password Reset Link Built From a Forged Host](/rules/auth.password-reset.poisoned/) (`auth.password-reset.poisoned`)
- [Sessions Survive a Password Reset](/rules/auth.password-reset.sessions-kept/) (`auth.password-reset.sessions-kept`)
- [Password Reset Token Sent to Another Site](/rules/auth.password-reset.token-leaked/) (`auth.password-reset.token-leaked`)
- [Password Reset Link Used More Than Once at the Same Time](/rules/auth.password-reset.token-race/) (`auth.password-reset.token-race`)
- [Password Reset Link Works Twice](/rules/auth.password-reset.token-reusable/) (`auth.password-reset.token-reusable`)
- [Guessable Password Reset Token](/rules/auth.password-reset.weak-token/) (`auth.password-reset.weak-token`)

[All rules](/rules/) · [Suppressing a finding](/ci/#accepting-findings-ignore-rules)
{% endraw %}
