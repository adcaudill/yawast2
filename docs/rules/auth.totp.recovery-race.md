---
layout: doc
title: "Recovery Code Used by Several Sessions at Once"
permalink: /rules/auth.totp.recovery-race/
section: reference
rule: auth.totp.recovery-race
description: "Several sessions, each signed in with the password and held at the code prompt, sent one recovery code at the same moment, and more than one of them was signed in after; one at a time, a recovery code works once."
---
<!-- Generated from the rule catalog by scripts/update-site-data.sh; edit internal/rules/catalog instead. -->
{% raw %}
<p class="rule-meta"><code>auth.totp.recovery-race</code> <span class="badge sev-medium">medium</span> <a class="badge" href="https://cwe.mitre.org/data/definitions/362.html">CWE-362</a> <a class="badge" href="https://cwe.mitre.org/data/definitions/294.html">CWE-294</a></p>

## What it means

Several sessions, each signed in with the password and held at the code prompt, sent one recovery code at the same moment, and more than one of them was signed in after; one at a time, a recovery code works once. A recovery code someone saw, or kept, signs in as many sessions as can send it together.

## How to fix it

Mark a recovery code used in the same atomic step that checks it (a conditional delete or update that succeeds for one request only).

## How yawast finds it

The [`auth.totp`](/checks/#auth.totp) check (Two-factor authentication (TOTP)): Signs in again and again with an account the scan registered and set up an authenticator app on (register.totp): before the code, with a used, old, or wrong code, with a recovery code twice, with one code (and one recovery code) in several sessions at once, after a password reset; and checks the secret, the recovery codes, and turning the app off. Needs register: {totp: true}. It runs at the intrusive level.

## References

- [PortSwigger - Race conditions](https://portswigger.net/web-security/race-conditions)
- [CWE-362](https://cwe.mitre.org/data/definitions/362.html)
- [CWE-294](https://cwe.mitre.org/data/definitions/294.html)

## Related findings

- [Short One-Time or Recovery Codes](/rules/auth.mfa.weak-code/) (`auth.mfa.weak-code`)
- [Two-Factor Authentication Bypassed](/rules/auth.totp.bypass/) (`auth.totp.bypass`)
- [Authenticator Code Used by Several Sessions at Once](/rules/auth.totp.code-race/) (`auth.totp.code-race`)
- [One-Time Code Accepted Twice](/rules/auth.totp.code-reuse/) (`auth.totp.code-reuse`)
- [Two-Factor Authentication Turned Off Without the Password](/rules/auth.totp.disable-without-reauth/) (`auth.totp.disable-without-reauth`)
- [No Limit on Wrong One-Time Codes](/rules/auth.totp.no-lockout/) (`auth.totp.no-lockout`)
- [Recovery Code Accepted Twice](/rules/auth.totp.recovery-reuse/) (`auth.totp.recovery-reuse`)
- [Password Reset Gets Past Two-Factor Authentication](/rules/auth.totp.reset-bypass/) (`auth.totp.reset-bypass`)
- [Authenticator Secret Sent to Another Site](/rules/auth.totp.secret-leaked/) (`auth.totp.secret-leaked`)
- [Authenticator Secret Shown After Setup](/rules/auth.totp.secret-shown-again/) (`auth.totp.secret-shown-again`)
- [Short Authenticator Secret](/rules/auth.totp.weak-secret/) (`auth.totp.weak-secret`)
- [One-Time Codes Accepted Long Before or After Their Time](/rules/auth.totp.window/) (`auth.totp.window`)

[All rules](/rules/) · [Suppressing a finding](/ci/#accepting-findings-ignore-rules)
{% endraw %}
