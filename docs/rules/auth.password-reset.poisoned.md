---
layout: doc
title: "Password Reset Link Built From a Forged Host"
permalink: /rules/auth.password-reset.poisoned/
section: reference
rule: auth.password-reset.poisoned
description: "Asked for a password reset with a forged host name (in the Host header, or X-Forwarded-Host or the like), the site emailed the account a reset link pointing at that host."
---
<!-- Generated from the rule catalog by scripts/update-site-data.sh; edit internal/rules/catalog instead. -->
{% raw %}
<p class="rule-meta"><code>auth.password-reset.poisoned</code> <span class="badge sev-high">high</span> <a class="badge" href="https://cwe.mitre.org/data/definitions/640.html">CWE-640</a></p>

## What it means

Asked for a password reset with a forged host name (in the Host header, or X-Forwarded-Host or the like), the site emailed the account a reset link pointing at that host. An attacker asks for a reset of the victim's account naming a host they control; the victim gets a genuine email from the site, and clicking its link sends the reset token to the attacker, who then sets the victim's password.

## How to fix it

Build links in emails from a configured base URL, never from the request's Host or forwarding headers. Behind a proxy, trust forwarding headers only from the proxy, and accept only the site's own host names (an allowed-hosts list).

## How yawast finds it

The [`auth.password-reset`](/checks/#auth.password-reset) check (Password reset): Requests password resets for an account whose email the scan reads, with forged hosts and extra addresses, reads the links emailed, and, for accounts the scan registered, resets the password with old and used links, and with one link's submission sent several times at once, and asks for ten reset emails in a row. Needs an inbox (auth.inbox) and an account with an address there. It runs at the intrusive level.

## References

- [PortSwigger - Password reset poisoning](https://portswigger.net/web-security/host-header/exploiting/password-reset-poisoning)
- [OWASP Forgot Password Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Forgot_Password_Cheat_Sheet.html)
- [CWE-640](https://cwe.mitre.org/data/definitions/640.html)

## Related findings

- [Password Reset Link Over HTTP](/rules/auth.password-reset.http-link/) (`auth.password-reset.http-link`)
- [No Notice That the Password Was Reset](/rules/auth.password-reset.no-notification/) (`auth.password-reset.no-notification`)
- [No Limit on Password Reset Emails](/rules/auth.password-reset.no-rate-limit/) (`auth.password-reset.no-rate-limit`)
- [Password Reset Link Sent to Another Address](/rules/auth.password-reset.other-address/) (`auth.password-reset.other-address`)
- [Sessions Survive a Password Reset](/rules/auth.password-reset.sessions-kept/) (`auth.password-reset.sessions-kept`)
- [Password Reset Token Sent to Another Site](/rules/auth.password-reset.token-leaked/) (`auth.password-reset.token-leaked`)
- [Older Password Reset Link Still Works](/rules/auth.password-reset.token-not-revoked/) (`auth.password-reset.token-not-revoked`)
- [Password Reset Link Used More Than Once at the Same Time](/rules/auth.password-reset.token-race/) (`auth.password-reset.token-race`)
- [Password Reset Link Works Twice](/rules/auth.password-reset.token-reusable/) (`auth.password-reset.token-reusable`)
- [Guessable Password Reset Token](/rules/auth.password-reset.weak-token/) (`auth.password-reset.weak-token`)

[All rules](/rules/) · [Suppressing a finding](/ci/#accepting-findings-ignore-rules)
{% endraw %}
