---
layout: doc
title: "Second Factor of Another Account Accepted"
permalink: /rules/auth.mfa.other-account/
section: reference
rule: auth.mfa.other-account
description: "One account's code completed the sign-in of another: entered at the other's prompt, or sent with the request naming the other account, which it then signed in as."
---
<!-- Generated from the rule catalog by scripts/update-site-data.sh; edit internal/rules/catalog instead. -->
{% raw %}
<p class="rule-meta"><code>auth.mfa.other-account</code> <span class="badge sev-high">high</span> <a class="badge" href="https://cwe.mitre.org/data/definitions/287.html">CWE-287</a> <a class="badge" href="https://cwe.mitre.org/data/definitions/639.html">CWE-639</a></p>

## What it means

One account's code completed the sign-in of another: entered at the other's prompt, or sent with the request naming the other account, which it then signed in as. Anyone with an account of their own and a second factor on it gets past everyone else's (and, where the request names the account, past their password too).

## How to fix it

Keep whose sign-in it is on the server, in the session the password step started, and never read it from the code step's request. Check the code against that account's own secret.

## How yawast finds it

The [`auth.totp`](/checks/#auth.totp) check (Two-factor authentication (TOTP)): Signs in again and again with accounts it registers and sets an authenticator app up on (register.totp): before the code, with a used, old, or wrong code, with a recovery code twice, with one code (and one recovery code) in several sessions at once, after a password reset; with no code, or another account's; by other ways in (HTTP Basic, an API, an emailed link); and checks the secret, the recovery codes, "remember this device", the limit on wrong codes, and setting up and turning off the app. Registers three accounts, tested at once: a site takes one code from each in 30 seconds. Needs register: {totp: true}. It runs at the intrusive level.

## References

- [PortSwigger - Vulnerabilities in multi-factor authentication](https://portswigger.net/web-security/authentication/multi-factor)
- [OWASP Multifactor Authentication Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Multifactor_Authentication_Cheat_Sheet.html)
- [CWE-287](https://cwe.mitre.org/data/definitions/287.html)
- [CWE-639](https://cwe.mitre.org/data/definitions/639.html)

## Related findings

- [Second Factor Changed Before the Code](/rules/auth.mfa.change-before-code/) (`auth.mfa.change-before-code`)
- [Second-Factor Code Not Checked](/rules/auth.mfa.code-not-checked/) (`auth.mfa.code-not-checked`)
- [Limit on Wrong Codes Got Around](/rules/auth.mfa.limit-bypass/) (`auth.mfa.limit-bypass`)
- [Second Factor Not Asked For by Another Way In](/rules/auth.mfa.other-way-in/) (`auth.mfa.other-way-in`)
- [Session ID Kept Through the Second Factor](/rules/auth.mfa.session-not-rotated/) (`auth.mfa.session-not-rotated`)
- [Sessions Kept After the Second Factor Is Turned On](/rules/auth.mfa.sessions-kept/) (`auth.mfa.sessions-kept`)
- [Second Factor Set Up Without the Password](/rules/auth.mfa.setup-no-reauth/) (`auth.mfa.setup-no-reauth`)
- [Remembered Device Outlives a Password Reset](/rules/auth.mfa.trust-kept/) (`auth.mfa.trust-kept`)
- [Remembered Device Works for Another Account](/rules/auth.mfa.trust-other-account/) (`auth.mfa.trust-other-account`)
- [Short One-Time or Recovery Codes](/rules/auth.mfa.weak-code/) (`auth.mfa.weak-code`)
- [Authenticator Code Used by Several Sessions at Once](/rules/auth.totp.code-race/) (`auth.totp.code-race`)
- [One-Time Code Accepted Twice](/rules/auth.totp.code-reuse/) (`auth.totp.code-reuse`)
- [Two-Factor Authentication Turned Off Without the Password](/rules/auth.totp.disable-without-reauth/) (`auth.totp.disable-without-reauth`)
- [No Limit on Wrong One-Time Codes](/rules/auth.totp.no-lockout/) (`auth.totp.no-lockout`)
- [Old Recovery Codes Still Work](/rules/auth.totp.old-recovery-codes/) (`auth.totp.old-recovery-codes`)
- [Recovery Code Used by Several Sessions at Once](/rules/auth.totp.recovery-race/) (`auth.totp.recovery-race`)
- [Recovery Code Accepted Twice](/rules/auth.totp.recovery-reuse/) (`auth.totp.recovery-reuse`)
- [Password Reset Gets Past Two-Factor Authentication](/rules/auth.totp.reset-bypass/) (`auth.totp.reset-bypass`)
- [Authenticator Secret Sent to Another Site](/rules/auth.totp.secret-leaked/) (`auth.totp.secret-leaked`)
- [Authenticator Secret Shown After Setup](/rules/auth.totp.secret-shown-again/) (`auth.totp.secret-shown-again`)
- [Second Factor Turned On Without a Right Code](/rules/auth.totp.setup-unverified/) (`auth.totp.setup-unverified`)
- [Short Authenticator Secret](/rules/auth.totp.weak-secret/) (`auth.totp.weak-secret`)
- [One-Time Codes Accepted Long Before or After Their Time](/rules/auth.totp.window/) (`auth.totp.window`)

[All rules](/rules/) · [Suppressing a finding](/ci/#accepting-findings-ignore-rules)
{% endraw %}
