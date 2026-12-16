---
layout: doc
title: "Second Account for the Same Address in Another Case"
permalink: /rules/auth.registration.case-duplicate/
section: reference
rule: auth.registration.case-duplicate
description: "Signing up with a registered account's address in the other case (SCAN+X@LAB.TEST for scan+x@lab.test) made a new account: the site emailed it a link to confirm, where the address as it was had been refused or answered otherwise."
---
<!-- Generated from the rule catalog by scripts/update-site-data.sh; edit internal/rules/catalog instead. -->
{% raw %}
<p class="rule-meta"><code>auth.registration.case-duplicate</code> <span class="badge sev-medium">medium</span> <a class="badge" href="https://cwe.mitre.org/data/definitions/178.html">CWE-178</a> <a class="badge" href="https://cwe.mitre.org/data/definitions/287.html">CWE-287</a></p>

## What it means

Signing up with a registered account's address in the other case (SCAN+X@LAB.TEST for scan+x@lab.test) made a new account: the site emailed it a link to confirm, where the address as it was had been refused or answered otherwise. Mail servers deliver both to the same mailbox, so two accounts share one address, and which of them a password reset, a social sign-in, or a support request reaches is the site's guess: a way to take over, or lock out, the other account.

## How to fix it

Compare addresses (and usernames) the way mail servers do: case ignored, after Unicode normalization; store them normalized, with a unique index on the normalized form.

## How yawast finds it

The [`auth.account-lifecycle`](/checks/#auth.account-lifecycle) check (Account activation and deletion): With register: and an inbox, registers an account of its own: checks the activation links or codes the site emails (patterns, reuse) and any password it emails, changes its email address and its password (to a common one, then back), then deletes the account from its settings and reports a session that stays signed in after it. Also reports an account that signs in before its address is confirmed (at sign-up, or after the address is changed), a sign-up form that says an address is already registered or takes it in another case as a new account, and markup typed at sign-up sent unescaped in the site's email. It runs at the intrusive level.

## References

- [OWASP - Authentication Cheat Sheet (user IDs)](https://cheatsheetseries.owasp.org/cheatsheets/Authentication_Cheat_Sheet.html#user-ids)
- [CWE-178](https://cwe.mitre.org/data/definitions/178.html)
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
- [Markup in Sign-up Fields Sent Unescaped in the Site's Email](/rules/auth.registration.email-markup/) (`auth.registration.email-markup`)
- [Account Usable Before Its Address Is Confirmed](/rules/auth.registration.unverified-sign-in/) (`auth.registration.unverified-sign-in`)
- [Ending a Session Leaves It Signed In](/rules/auth.session.end-ineffective/) (`auth.session.end-ineffective`)
- [Sessions Ended Without Signing In Again](/rules/auth.session.end-without-reauth/) (`auth.session.end-without-reauth`)
- [Session Kept After the Account Is Deleted](/rules/auth.session.kept-after-delete/) (`auth.session.kept-after-delete`)
- [User Enumeration via the Sign-up Form](/rules/auth.user-enum.registration/) (`auth.user-enum.registration`)

[All rules](/rules/) · [Suppressing a finding](/ci/#accepting-findings-ignore-rules)
{% endraw %}
