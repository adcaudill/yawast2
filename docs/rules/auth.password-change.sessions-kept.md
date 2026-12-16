---
layout: doc
title: "Other Sessions Kept After a Password Change"
permalink: /rules/auth.password-change.sessions-kept/
section: reference
rule: auth.password-change.sessions-kept
description: "On the settings page of an account the scan registered, the password was changed; a session signed in before the change was still signed in afterwards, and the change offered no way to end the account's other sessions (no \"sign out of other sessions\" option, nor a note that it would)."
---
<!-- Generated from the rule catalog by scripts/update-site-data.sh; edit internal/rules/catalog instead. -->
{% raw %}
<p class="rule-meta"><code>auth.password-change.sessions-kept</code> <span class="badge sev-low">low</span> <a class="badge" href="https://cwe.mitre.org/data/definitions/613.html">CWE-613</a></p>

## What it means

On the settings page of an account the scan registered, the password was changed; a session signed in before the change was still signed in afterwards, and the change offered no way to end the account's other sessions (no "sign out of other sessions" option, nor a note that it would). Someone who took the account, or a session on a lost device, keeps it after the owner changes the password to lock them out.

## How to fix it

On a password change (and any change of an authentication factor), end the account's other sessions, or offer to, ticked by default; and let the user see and end sessions from the account's settings.

## How yawast finds it

The [`auth.account-lifecycle`](/checks/#auth.account-lifecycle) check (Account activation and deletion): With register: and an inbox, registers an account of its own: checks the activation links or codes the site emails (patterns, reuse) and any password it emails, changes its email address and its password (to a common one, then back), then deletes the account from its settings and reports a session that stays signed in after it. Also reports an account that signs in before its address is confirmed (at sign-up, or after the address is changed), a sign-up form that says an address is already registered or takes it in another case as a new account, and markup typed at sign-up sent unescaped in the site's email. It runs at the intrusive level.

## References

- [OWASP ASVS 5.0 - V7.4.3](https://github.com/OWASP/ASVS/blob/v5.0.0/5.0/en/0x16-V7-Session-Management.md)
- [CWE-613](https://cwe.mitre.org/data/definitions/613.html)

## Related findings

- [Account Activation Link Signs In Again](/rules/auth.activation.login-reusable/) (`auth.activation.login-reusable`)
- [Account Activation Link Accepted Again](/rules/auth.activation.reusable/) (`auth.activation.reusable`)
- [Predictable Account Activation Token](/rules/auth.activation.weak-token/) (`auth.activation.weak-token`)
- [No Notice to the Old Address of an Email Change](/rules/auth.email-change.no-notification/) (`auth.email-change.no-notification`)
- [Account Address Changed Before the New One Is Confirmed](/rules/auth.email-change.unconfirmed/) (`auth.email-change.unconfirmed`)
- [Initial Password Not Changed After First Use](/rules/auth.initial-password.reusable/) (`auth.initial-password.reusable`)
- [Weak Initial Password](/rules/auth.initial-password.weak/) (`auth.initial-password.weak`)
- [Password Change Accepts a Common Password](/rules/auth.password-change.common-accepted/) (`auth.password-change.common-accepted`)
- [Password Emailed to the User](/rules/auth.password.emailed/) (`auth.password.emailed`)
- [Second Account for the Same Address in Another Case](/rules/auth.registration.case-duplicate/) (`auth.registration.case-duplicate`)
- [Markup in Sign-up Fields Sent Unescaped in the Site's Email](/rules/auth.registration.email-markup/) (`auth.registration.email-markup`)
- [Account Usable Before Its Address Is Confirmed](/rules/auth.registration.unverified-sign-in/) (`auth.registration.unverified-sign-in`)
- [Ending a Session Leaves It Signed In](/rules/auth.session.end-ineffective/) (`auth.session.end-ineffective`)
- [Sessions Ended Without Signing In Again](/rules/auth.session.end-without-reauth/) (`auth.session.end-without-reauth`)
- [Session Kept After the Account Is Deleted](/rules/auth.session.kept-after-delete/) (`auth.session.kept-after-delete`)
- [User Enumeration via the Sign-up Form](/rules/auth.user-enum.registration/) (`auth.user-enum.registration`)

[All rules](/rules/) · [Suppressing a finding](/ci/#accepting-findings-ignore-rules)
{% endraw %}
