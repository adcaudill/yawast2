---
layout: doc
title: "One-Time Code Accepted Twice"
permalink: /rules/auth.totp.code-reuse/
section: reference
rule: auth.totp.code-reuse
description: "A TOTP code that signed in once signed in again, within its 30 seconds."
---
<!-- Generated from the rule catalog by scripts/update-site-data.sh; edit internal/rules/catalog instead. -->
{% raw %}
<p class="rule-meta"><code>auth.totp.code-reuse</code> <span class="badge sev-medium">medium</span> <a class="badge" href="https://cwe.mitre.org/data/definitions/294.html">CWE-294</a></p>

## What it means

A TOTP code that signed in once signed in again, within its 30 seconds. Someone who sees the code (over a shoulder, in a phishing proxy, from malware) can use it again while it lasts. RFC 6238 says a verifier must not accept a code a second time.

## How to fix it

Record the last time step whose code each account used, and refuse codes for that step or earlier.

## How yawast finds it

The [`auth.totp`](/checks/#auth.totp) check (Two-factor authentication (TOTP)): Signs in again and again with accounts it registers and sets an authenticator app up on (register.totp): before the code, with a used, old, or wrong code, with a recovery code twice, with one code (and one recovery code) in several sessions at once, after a password reset; with no code, or another account's; by other ways in (HTTP Basic, an API, an emailed link); and checks the secret, the recovery codes, "remember this device", the limit on wrong codes, and setting up and turning off the app. Registers three accounts, tested at once: a site takes one code from each in 30 seconds. Needs register: {totp: true}. It runs at the intrusive level.

## References

- [RFC 6238 section 5.2](https://www.rfc-editor.org/rfc/rfc6238#section-5.2)
- [CWE-294](https://cwe.mitre.org/data/definitions/294.html)

## Related findings

- [Second Factor Changed Before the Code](/rules/auth.mfa.change-before-code/) (`auth.mfa.change-before-code`)
- [Second-Factor Code Not Checked](/rules/auth.mfa.code-not-checked/) (`auth.mfa.code-not-checked`)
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
