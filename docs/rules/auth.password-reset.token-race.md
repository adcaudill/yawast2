---
layout: doc
title: "Password Reset Link Used More Than Once at the Same Time"
permalink: /rules/auth.password-reset.token-race/
section: reference
rule: auth.password-reset.token-race
description: "Several copies of one reset link's new-password submission, sent at once, were answered as setting the password, while the same submission sent again after them was refused: the link is used once when used one at a time, but checking that it's unused and marking it used aren't one step, and requests that arrive together all pass the check."
---
<!-- Generated from the rule catalog by scripts/update-site-data.sh; edit internal/rules/catalog instead. -->
{% raw %}
<p class="rule-meta"><code>auth.password-reset.token-race</code> <span class="badge sev-low">low</span> <a class="badge" href="https://cwe.mitre.org/data/definitions/362.html">CWE-362</a> <a class="badge" href="https://cwe.mitre.org/data/definitions/640.html">CWE-640</a></p>

## What it means

Several copies of one reset link's new-password submission, sent at once, were answered as setting the password, while the same submission sent again after them was refused: the link is used once when used one at a time, but checking that it's unused and marking it used aren't one step, and requests that arrive together all pass the check. A reset link is meant for one use; whatever else the site treats as single-use the same way (codes, coupons, invitations) can be used more than once by sending it in bursts.

## How to fix it

Mark the token used in the same step that checks it (an update that succeeds for one request only, such as one conditional on its being unused, or a row lock), before acting on it.

## How yawast finds it

The [`auth.password-reset`](/checks/#auth.password-reset) check (Password reset): Requests password resets for an account whose email the scan reads, with forged hosts and extra addresses, reads the links emailed, and, for accounts the scan registered, resets the password with old and used links, and with one link's submission sent several times at once, and asks for ten reset emails in a row. Needs an inbox (auth.inbox) and an account with an address there. It runs at the intrusive level.

## References

- [PortSwigger - Race conditions](https://portswigger.net/web-security/race-conditions)
- [OWASP - Forgot Password Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Forgot_Password_Cheat_Sheet.html)
- [CWE-362](https://cwe.mitre.org/data/definitions/362.html)
- [CWE-640](https://cwe.mitre.org/data/definitions/640.html)

## Related findings

- [Password Reset Link Over HTTP](/rules/auth.password-reset.http-link/) (`auth.password-reset.http-link`)
- [No Notice That the Password Was Reset](/rules/auth.password-reset.no-notification/) (`auth.password-reset.no-notification`)
- [No Limit on Password Reset Emails](/rules/auth.password-reset.no-rate-limit/) (`auth.password-reset.no-rate-limit`)
- [Password Reset Link Sent to Another Address](/rules/auth.password-reset.other-address/) (`auth.password-reset.other-address`)
- [Password Reset Link Built From a Forged Host](/rules/auth.password-reset.poisoned/) (`auth.password-reset.poisoned`)
- [Sessions Survive a Password Reset](/rules/auth.password-reset.sessions-kept/) (`auth.password-reset.sessions-kept`)
- [Password Reset Token Sent to Another Site](/rules/auth.password-reset.token-leaked/) (`auth.password-reset.token-leaked`)
- [Older Password Reset Link Still Works](/rules/auth.password-reset.token-not-revoked/) (`auth.password-reset.token-not-revoked`)
- [Password Reset Link Works Twice](/rules/auth.password-reset.token-reusable/) (`auth.password-reset.token-reusable`)
- [Guessable Password Reset Token](/rules/auth.password-reset.weak-token/) (`auth.password-reset.weak-token`)

[All rules](/rules/) · [Suppressing a finding](/ci/#accepting-findings-ignore-rules)
{% endraw %}
