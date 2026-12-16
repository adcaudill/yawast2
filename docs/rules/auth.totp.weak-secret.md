---
layout: doc
title: "Short Authenticator Secret"
permalink: /rules/auth.totp.weak-secret/
section: reference
rule: auth.totp.weak-secret
description: "The authenticator app's secret is under 128 bits."
---
<!-- Generated from the rule catalog by scripts/update-site-data.sh; edit internal/rules/catalog instead. -->
{% raw %}
<p class="rule-meta"><code>auth.totp.weak-secret</code> <span class="badge sev-low">low</span> <a class="badge" href="https://cwe.mitre.org/data/definitions/326.html">CWE-326</a></p>

## What it means

The authenticator app's secret is under 128 bits. RFC 4226 requires at least 128 and recommends 160; a shorter secret is easier to recover from observed codes.

## How to fix it

Generate secrets of 160 bits (20 bytes) from a cryptographically secure random generator.

## How yawast finds it

The [`auth.totp`](/checks/#auth.totp) check (Two-factor authentication (TOTP)): Signs in again and again with an account the scan registered and set up an authenticator app on (register.totp): before the code, with a used, old, or wrong code, with a recovery code twice, with one code (and one recovery code) in several sessions at once, after a password reset; and checks the secret, the recovery codes, and turning the app off. Needs register: {totp: true}. It runs at the intrusive level.

## References

- [RFC 4226 section 4](https://www.rfc-editor.org/rfc/rfc4226#section-4)
- [CWE-326](https://cwe.mitre.org/data/definitions/326.html)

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
- [One-Time Codes Accepted Long Before or After Their Time](/rules/auth.totp.window/) (`auth.totp.window`)

[All rules](/rules/) · [Suppressing a finding](/ci/#accepting-findings-ignore-rules)
{% endraw %}
