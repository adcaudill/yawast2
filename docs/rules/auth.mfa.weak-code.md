---
layout: doc
title: "Short One-Time or Recovery Codes"
permalink: /rules/auth.mfa.weak-code/
section: reference
rule: auth.mfa.weak-code
description: "A code that stands in for a second factor carries under 20 bits, by its length and the characters it uses: a code the site emailed to sign in (four digits, for instance), or the recovery (backup) codes shown when the authenticator app was set up."
---
<!-- Generated from the rule catalog by scripts/update-site-data.sh; edit internal/rules/catalog instead. -->
{% raw %}
<p class="rule-meta"><code>auth.mfa.weak-code</code> <span class="badge sev-medium">medium</span> <a class="badge" href="https://cwe.mitre.org/data/definitions/330.html">CWE-330</a> <a class="badge" href="https://cwe.mitre.org/data/definitions/521.html">CWE-521</a></p>

## What it means

A code that stands in for a second factor carries under 20 bits, by its length and the characters it uses: a code the site emailed to sign in (four digits, for instance), or the recovery (backup) codes shown when the authenticator app was set up. A short code can be guessed with the password in hand, more so where wrong codes aren't limited. ASVS counts six random digits as enough.

## How to fix it

Make emailed codes and recovery codes of at least 20 bits from a cryptographically secure random generator (six digits, or four letters and digits; recovery codes are better at 50 or more), and limit wrong guesses.

## How yawast finds it

The [`auth.login`](/checks/#auth.login) check (Sign in (authenticated scan)): Signs in as the scan's account (--login-user, or the first account in the configuration's auth section): through the headless browser for a sign-in form, or with HTTP Basic, a token, or headers. The session goes with every request to the target. It runs at the passive level.

The [`auth.totp`](/checks/#auth.totp) check (Two-factor authentication (TOTP)): Signs in again and again with accounts it registers and sets an authenticator app up on (register.totp): before the code, with a used, old, or wrong code, with a recovery code twice, with one code (and one recovery code) in several sessions at once, after a password reset; with no code, or another account's; by other ways in (HTTP Basic, an API, an emailed link); and checks the secret, the recovery codes, "remember this device", the limit on wrong codes, and setting up and turning off the app. Registers three accounts, tested at once: a site takes one code from each in 30 seconds. Needs register: {totp: true}. It runs at the intrusive level.

## References

- [OWASP ASVS 5.0 - V6.5.4](https://github.com/OWASP/ASVS/blob/v5.0.0/5.0/en/0x15-V6-Authentication.md)
- [NIST SP 800-63B section 5.1.2 (look-up secrets)](https://pages.nist.gov/800-63-3/sp800-63b.html#lookupsecrets)
- [CWE-330](https://cwe.mitre.org/data/definitions/330.html)
- [CWE-521](https://cwe.mitre.org/data/definitions/521.html)

## Related findings

- [Email Used as an Authentication Factor](/rules/auth.email-factor/) (`auth.email-factor`)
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
