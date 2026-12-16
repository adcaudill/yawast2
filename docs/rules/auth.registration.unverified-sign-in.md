---
layout: doc
title: "Account Usable Before Its Address Is Confirmed"
permalink: /rules/auth.registration.unverified-sign-in/
section: reference
rule: auth.registration.unverified-sign-in
description: "The site emailed a link to confirm a new account's address, and the account signed in before the link was followed."
---
<!-- Generated from the rule catalog by scripts/update-site-data.sh; edit internal/rules/catalog instead. -->
{% raw %}
<p class="rule-meta"><code>auth.registration.unverified-sign-in</code> <span class="badge sev-low">low</span> <a class="badge" href="https://cwe.mitre.org/data/definitions/287.html">CWE-287</a></p>

## What it means

The site emailed a link to confirm a new account's address, and the account signed in before the link was followed. Anyone can open an account in another person's address and use it: and, where the site later joins sign-ins by address (signing in with a social account, or the owner setting a password), take over the account the owner believes is theirs (pre-account takeover).

## How to fix it

Don't let an account sign in (or do anything beyond confirming its address) until its address is confirmed; and don't join another way of signing in to an account whose address isn't confirmed.

## How yawast finds it

The [`auth.account-lifecycle`](/checks/#auth.account-lifecycle) check (Account activation and deletion): With register: and an inbox, registers an account of its own: checks the activation links or codes the site emails (patterns, reuse) and any password it emails, changes its email address and its password (to a common one, then back), then deletes the account from its settings and reports a session that stays signed in after it. Also reports an account that signs in before its address is confirmed (at sign-up, or after the address is changed), a sign-up form that says an address is already registered or takes it in another case as a new account, and markup typed at sign-up sent unescaped in the site's email. It runs at the intrusive level.

## References

- [Sudhodanan and Paverd - Pre-hijacked accounts (USENIX Security 2022)](https://www.usenix.org/conference/usenixsecurity22/presentation/sudhodanan)
- [CWE-287](https://cwe.mitre.org/data/definitions/287.html)

## Related findings

- [Account Activation Link Signs In Again](/rules/auth.activation.login-reusable/) (`auth.activation.login-reusable`)
- [Account Activation Link Accepted Again](/rules/auth.activation.reusable/) (`auth.activation.reusable`)
- [Predictable Account Activation Token](/rules/auth.activation.weak-token/) (`auth.activation.weak-token`)
- [No Notice to the Old Address of an Email Change](/rules/auth.email-change.no-notification/) (`auth.email-change.no-notification`)
- [Account Address Changed Before the New One Is Confirmed](/rules/auth.email-change.unconfirmed/) (`auth.email-change.unconfirmed`)
- [Initial Password Not Changed After First Use](/rules/auth.initial-password.reusable/) (`auth.initial-password.reusable`)
- [Weak Initial Password](/rules/auth.initial-password.weak/) (`auth.initial-password.weak`)
- [Password Change Accepts a Common Password](/rules/auth.password-change.common-accepted/) (`auth.password-change.common-accepted`)
- [Other Sessions Kept After a Password Change](/rules/auth.password-change.sessions-kept/) (`auth.password-change.sessions-kept`)
- [Password Emailed to the User](/rules/auth.password.emailed/) (`auth.password.emailed`)
- [Second Account for the Same Address in Another Case](/rules/auth.registration.case-duplicate/) (`auth.registration.case-duplicate`)
- [Markup in Sign-up Fields Sent Unescaped in the Site's Email](/rules/auth.registration.email-markup/) (`auth.registration.email-markup`)
- [Ending a Session Leaves It Signed In](/rules/auth.session.end-ineffective/) (`auth.session.end-ineffective`)
- [Sessions Ended Without Signing In Again](/rules/auth.session.end-without-reauth/) (`auth.session.end-without-reauth`)
- [Session Kept After the Account Is Deleted](/rules/auth.session.kept-after-delete/) (`auth.session.kept-after-delete`)
- [User Enumeration via the Sign-up Form](/rules/auth.user-enum.registration/) (`auth.user-enum.registration`)

[All rules](/rules/) · [Suppressing a finding](/ci/#accepting-findings-ignore-rules)
{% endraw %}
