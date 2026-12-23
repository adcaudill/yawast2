---
layout: doc
title: "Second-Factor Code Not Checked"
permalink: /rules/auth.mfa.code-not-checked/
section: reference
rule: auth.mfa.code-not-checked
description: "At the code prompt, a wrong code signed in, or the prompt's request did with the code left out, empty, null, or a list."
---
<!-- Generated from the rule catalog by scripts/update-site-data.sh; edit internal/rules/catalog instead. -->
{% raw %}
<p class="rule-meta"><code>auth.mfa.code-not-checked</code> <span class="badge sev-high">high</span> <a class="badge" href="https://cwe.mitre.org/data/definitions/287.html">CWE-287</a> <a class="badge" href="https://cwe.mitre.org/data/definitions/303.html">CWE-303</a></p>

## What it means

At the code prompt, a wrong code signed in, or the prompt's request did with the code left out, empty, null, or a list. The site asks for the code without checking it, checks it only when there is one, or compares it in a way those pass. The password alone is then enough.

## How to fix it

Refuse the sign-in unless the request has a code, as a string, that matches the one expected for the account the sign-in is for. Treat a missing or malformed code as a wrong one.

## How yawast finds it

The [`auth.email-code`](/checks/#auth.email-code) check (Emailed sign-in codes): With an account the scan registered whose sign-in emails a code after the password: looks for the code in the site's answers; enters none, a wrong one, a used one, another sign-in's, and one a newer replaced; tries the password alone by other ways in; and enters thirty wrong codes at one prompt (or, where that ends the sign-in, at once, and over several sign-ins), then the emailed one. Needs register: and an inbox. It runs at the intrusive level.

The [`auth.totp`](/checks/#auth.totp) check (Two-factor authentication (TOTP)): Signs in again and again with accounts it registers and sets an authenticator app up on (register.totp): before the code, with a used, old, or wrong code, with a recovery code twice, with one code (and one recovery code) in several sessions at once, after a password reset; with no code, or another account's; by other ways in (HTTP Basic, an API, an emailed link); and checks the secret, the recovery codes, "remember this device", the limit on wrong codes, and setting up and turning off the app. Registers three accounts, tested at once: a site takes one code from each in 30 seconds. Needs register: {totp: true}. It runs at the intrusive level.

## References

- [PortSwigger - Vulnerabilities in multi-factor authentication](https://portswigger.net/web-security/authentication/multi-factor)
- [OWASP Multifactor Authentication Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Multifactor_Authentication_Cheat_Sheet.html)
- [CWE-287](https://cwe.mitre.org/data/definitions/287.html)
- [CWE-303](https://cwe.mitre.org/data/definitions/303.html)

## Related findings

- [Emailed Sign-in Code in the Site's Own Answer](/rules/auth.email-code.in-response/) (`auth.email-code.in-response`)
- [No Limit on Guessing an Emailed Sign-in Code](/rules/auth.email-code.no-limit/) (`auth.email-code.no-limit`)
- [Emailed Sign-in Code Not Tied to Its Sign-in](/rules/auth.email-code.not-bound/) (`auth.email-code.not-bound`)
- [Emailed Sign-in Code Works Twice](/rules/auth.email-code.reusable/) (`auth.email-code.reusable`)
- [Emailed Code Works After a New One Is Sent](/rules/auth.email-code.superseded/) (`auth.email-code.superseded`)
- [Second Factor Changed Before the Code](/rules/auth.mfa.change-before-code/) (`auth.mfa.change-before-code`)
- [Limit on Wrong Codes Got Around](/rules/auth.mfa.limit-bypass/) (`auth.mfa.limit-bypass`)
- [Second Factor of Another Account Accepted](/rules/auth.mfa.other-account/) (`auth.mfa.other-account`)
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
