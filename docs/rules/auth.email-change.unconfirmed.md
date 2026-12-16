---
layout: doc
title: "Account Address Changed Before the New One Is Confirmed"
permalink: /rules/auth.email-change.unconfirmed/
section: reference
rule: auth.email-change.unconfirmed
description: "After the account's address was changed on its settings page, the account signed in with the new address before it was confirmed (before the link the site emailed it was followed, or with no email to it at all)."
---
<!-- Generated from the rule catalog by scripts/update-site-data.sh; edit internal/rules/catalog instead. -->
{% raw %}
<p class="rule-meta"><code>auth.email-change.unconfirmed</code> <span class="badge sev-medium">medium</span> <a class="badge" href="https://cwe.mitre.org/data/definitions/287.html">CWE-287</a> <a class="badge" href="https://cwe.mitre.org/data/definitions/640.html">CWE-640</a></p>

## What it means

After the account's address was changed on its settings page, the account signed in with the new address before it was confirmed (before the link the site emailed it was followed, or with no email to it at all). Whoever can use the account (for a moment, or by a CSRF on the form) can attach an address they don't own, or one that isn't anybody's yet: the site then sends resets and notices there, and joins sign-ins by that address (a social sign-in) to this account.

## How to fix it

Keep the old address in effect until the new one is confirmed by a link or code sent to it, and tell the old address of the change, with a way to undo it.

## How yawast finds it

The [`auth.account-lifecycle`](/checks/#auth.account-lifecycle) check (Account activation and deletion): With register: and an inbox, registers an account of its own: checks the activation links or codes the site emails (patterns, reuse) and any password it emails, changes its email address and its password (to a common one, then back), then deletes the account from its settings and reports a session that stays signed in after it. Also reports an account that signs in before its address is confirmed (at sign-up, or after the address is changed), a sign-up form that says an address is already registered or takes it in another case as a new account, and markup typed at sign-up sent unescaped in the site's email. It runs at the intrusive level.

## References

- [OWASP ASVS 5.0 - V6.3.7 (notify users of changes to authentication details)](https://github.com/OWASP/ASVS/blob/v5.0.0/5.0/en/0x15-V6-Authentication.md)
- [CWE-287](https://cwe.mitre.org/data/definitions/287.html)
- [CWE-640](https://cwe.mitre.org/data/definitions/640.html)

## Related findings

- [Account Activation Link Signs In Again](/rules/auth.activation.login-reusable/) (`auth.activation.login-reusable`)
- [Account Activation Link Accepted Again](/rules/auth.activation.reusable/) (`auth.activation.reusable`)
- [Predictable Account Activation Token](/rules/auth.activation.weak-token/) (`auth.activation.weak-token`)
- [No Notice to the Old Address of an Email Change](/rules/auth.email-change.no-notification/) (`auth.email-change.no-notification`)
- [Initial Password Not Changed After First Use](/rules/auth.initial-password.reusable/) (`auth.initial-password.reusable`)
- [Weak Initial Password](/rules/auth.initial-password.weak/) (`auth.initial-password.weak`)
- [Password Change Accepts a Common Password](/rules/auth.password-change.common-accepted/) (`auth.password-change.common-accepted`)
- [Other Sessions Kept After a Password Change](/rules/auth.password-change.sessions-kept/) (`auth.password-change.sessions-kept`)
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
