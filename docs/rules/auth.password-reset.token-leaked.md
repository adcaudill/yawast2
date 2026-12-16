---
layout: doc
title: "Password Reset Token Sent to Another Site"
permalink: /rules/auth.password-reset.token-leaked/
section: reference
rule: auth.password-reset.token-leaked
description: "Opening the reset link, the page sent its token to another site: in a request's URL or body (often an analytics or tag-manager script reporting the page's address) or in the Referer header of a request for a third-party resource."
---
<!-- Generated from the rule catalog by scripts/update-site-data.sh; edit internal/rules/catalog instead. -->
{% raw %}
<p class="rule-meta"><code>auth.password-reset.token-leaked</code> <span class="badge sev-medium">medium</span> <a class="badge" href="https://cwe.mitre.org/data/definitions/598.html">CWE-598</a> <a class="badge" href="https://cwe.mitre.org/data/definitions/640.html">CWE-640</a></p>

## What it means

Opening the reset link, the page sent its token to another site: in a request's URL or body (often an analytics or tag-manager script reporting the page's address) or in the Referer header of a request for a third-party resource. Whoever runs that site, and anyone who can read its logs, can use the token to set the account's password.

## How to fix it

Send Referrer-Policy: no-referrer (or same-origin) on reset pages, keep third-party scripts off them, and move the token out of the URL once the page has it (a redirect to a URL without it, with the token kept in the session or a form field).

## How yawast finds it

The [`auth.password-reset`](/checks/#auth.password-reset) check (Password reset): Requests password resets for an account whose email the scan reads, with forged hosts and extra addresses, reads the links emailed, and, for accounts the scan registered, resets the password with old and used links, and with one link's submission sent several times at once, and asks for ten reset emails in a row. Needs an inbox (auth.inbox) and an account with an address there. It runs at the intrusive level.

## References

- [OWASP Forgot Password Cheat Sheet - URL tokens](https://cheatsheetseries.owasp.org/cheatsheets/Forgot_Password_Cheat_Sheet.html#url-tokens)
- [CWE-598](https://cwe.mitre.org/data/definitions/598.html)
- [CWE-640](https://cwe.mitre.org/data/definitions/640.html)

## Related findings

- [Password Reset Link Over HTTP](/rules/auth.password-reset.http-link/) (`auth.password-reset.http-link`)
- [No Notice That the Password Was Reset](/rules/auth.password-reset.no-notification/) (`auth.password-reset.no-notification`)
- [No Limit on Password Reset Emails](/rules/auth.password-reset.no-rate-limit/) (`auth.password-reset.no-rate-limit`)
- [Password Reset Link Sent to Another Address](/rules/auth.password-reset.other-address/) (`auth.password-reset.other-address`)
- [Password Reset Link Built From a Forged Host](/rules/auth.password-reset.poisoned/) (`auth.password-reset.poisoned`)
- [Sessions Survive a Password Reset](/rules/auth.password-reset.sessions-kept/) (`auth.password-reset.sessions-kept`)
- [Older Password Reset Link Still Works](/rules/auth.password-reset.token-not-revoked/) (`auth.password-reset.token-not-revoked`)
- [Password Reset Link Used More Than Once at the Same Time](/rules/auth.password-reset.token-race/) (`auth.password-reset.token-race`)
- [Password Reset Link Works Twice](/rules/auth.password-reset.token-reusable/) (`auth.password-reset.token-reusable`)
- [Guessable Password Reset Token](/rules/auth.password-reset.weak-token/) (`auth.password-reset.weak-token`)

[All rules](/rules/) · [Suppressing a finding](/ci/#accepting-findings-ignore-rules)
{% endraw %}
