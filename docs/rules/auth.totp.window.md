---
layout: doc
title: "One-Time Codes Accepted Long Before or After Their Time"
permalink: /rules/auth.totp.window/
section: reference
rule: auth.totp.window
description: "Codes for times minutes away from now signed in."
---
<!-- Generated from the rule catalog by scripts/update-site-data.sh; edit internal/rules/catalog instead. -->
{% raw %}
<p class="rule-meta"><code>auth.totp.window</code> <span class="badge sev-low">low</span> <a class="badge" href="https://cwe.mitre.org/data/definitions/287.html">CWE-287</a></p>

## What it means

Codes for times minutes away from now signed in. A wide window lets a stolen code be used long after it was shown, and multiplies the codes a guess can hit. RFC 6238 recommends allowing at most one step (30 seconds) of clock difference.

## How to fix it

Accept the current step's code, and at most one step either side.

## How yawast finds it

The [`auth.totp`](/checks/#auth.totp) check (Two-factor authentication (TOTP)): Signs in again and again with an account the scan registered and set up an authenticator app on (register.totp): before the code, with a used, old, or wrong code, with a recovery code twice, with one code (and one recovery code) in several sessions at once, after a password reset; and checks the secret, the recovery codes, and turning the app off. Needs register: {totp: true}. It runs at the intrusive level.

## References

- [RFC 6238 section 5.2](https://www.rfc-editor.org/rfc/rfc6238#section-5.2)
- [CWE-287](https://cwe.mitre.org/data/definitions/287.html)

## Related findings

- [Short One-Time or Recovery Codes](/rules/auth.mfa.weak-code/) (`auth.mfa.weak-code`)
- [Two-Factor Authentication Bypassed](/rules/auth.totp.bypass/) (`auth.totp.bypass`)
- [Authenticator Code Used by Several Sessions at Once](/rules/auth.totp.code-race/) (`auth.totp.code-race`)
- [One-Time Code Accepted Twice](/rules/auth.totp.code-reuse/) (`auth.totp.code-reuse`)
- [Two-Factor Authentication Turned Off Without the Password](/rules/auth.totp.disable-without-reauth/) (`auth.totp.disable-without-reauth`)
- [No Limit on Wrong One-Time Codes](/rules/auth.totp.no-lockout/) (`auth.totp.no-lockout`)
- [Recovery Code Used by Several Sessions at Once](/rules/auth.totp.recovery-race/) (`auth.totp.recovery-race`)
- [Recovery Code Accepted Twice](/rules/auth.totp.recovery-reuse/) (`auth.totp.recovery-reuse`)
- [Password Reset Gets Past Two-Factor Authentication](/rules/auth.totp.reset-bypass/) (`auth.totp.reset-bypass`)
- [Authenticator Secret Sent to Another Site](/rules/auth.totp.secret-leaked/) (`auth.totp.secret-leaked`)
- [Authenticator Secret Shown After Setup](/rules/auth.totp.secret-shown-again/) (`auth.totp.secret-shown-again`)
- [Short Authenticator Secret](/rules/auth.totp.weak-secret/) (`auth.totp.weak-secret`)

[All rules](/rules/) · [Suppressing a finding](/ci/#accepting-findings-ignore-rules)
{% endraw %}
