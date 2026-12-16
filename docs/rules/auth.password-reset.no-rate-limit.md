---
layout: doc
title: "No Limit on Password Reset Emails"
permalink: /rules/auth.password-reset.no-rate-limit/
section: reference
rule: auth.password-reset.no-rate-limit
description: "Ten password reset emails, asked for one right after the other for one account, all arrived: the site doesn't limit how often it sends them."
---
<!-- Generated from the rule catalog by scripts/update-site-data.sh; edit internal/rules/catalog instead. -->
{% raw %}
<p class="rule-meta"><code>auth.password-reset.no-rate-limit</code> <span class="badge sev-low">low</span> <a class="badge" href="https://cwe.mitre.org/data/definitions/770.html">CWE-770</a> <a class="badge" href="https://cwe.mitre.org/data/definitions/799.html">CWE-799</a></p>

## What it means

Ten password reset emails, asked for one right after the other for one account, all arrived: the site doesn't limit how often it sends them. Anyone who knows an address can fill its mailbox with them (or, where a reset sends a text message, run up the site's costs), and the flood can hide a real message among them.

## How to fix it

Limit reset requests per account and per client (for example, a few an hour), answering the same either way so the limit doesn't reveal which addresses have accounts.

## How yawast finds it

The [`auth.password-reset`](/checks/#auth.password-reset) check (Password reset): Requests password resets for an account whose email the scan reads, with forged hosts and extra addresses, reads the links emailed, and, for accounts the scan registered, resets the password with old and used links, and with one link's submission sent several times at once, and asks for ten reset emails in a row. Needs an inbox (auth.inbox) and an account with an address there. It runs at the intrusive level.

## References

- [OWASP - Forgot Password Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Forgot_Password_Cheat_Sheet.html)
- [CWE-770](https://cwe.mitre.org/data/definitions/770.html)
- [CWE-799](https://cwe.mitre.org/data/definitions/799.html)

## Related findings

- [Password Reset Link Over HTTP](/rules/auth.password-reset.http-link/) (`auth.password-reset.http-link`)
- [No Notice That the Password Was Reset](/rules/auth.password-reset.no-notification/) (`auth.password-reset.no-notification`)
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
