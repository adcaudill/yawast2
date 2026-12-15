---
layout: doc
title: "Email Used as an Authentication Factor"
permalink: /rules/auth.email-factor/
section: reference
rule: auth.email-factor
description: "The scan's account signs in with something the site emails: a link or code alone (email is the only factor), or a code after the password (email is the second factor)."
---
<!-- Generated from the rule catalog by scripts/update-site-data.sh; edit internal/rules/catalog instead. -->
{% raw %}
<p class="rule-meta"><code>auth.email-factor</code> <span class="badge sev-low">low</span> <a class="badge" href="https://cwe.mitre.org/data/definitions/308.html">CWE-308</a></p>

## What it means

The scan's account signs in with something the site emails: a link or code alone (email is the only factor), or a code after the password (email is the second factor). Whoever can read the mailbox (a compromised or shared email account, a forwarding rule, a reused email password) then has that factor, and email travels and is stored with little protection. OWASP ASVS asks that email be used as neither a single nor a second factor at level 3 (V6.3.6).

## How to fix it

Offer an authenticator app (TOTP), passkeys, or security keys as the second factor, and keep emailed links for verifying addresses and recovery, with care.

## How yawast finds it

The [`auth.login`](/checks/#auth.login) check (Sign in (authenticated scan)): Signs in as the scan's account (--login-user, or the first account in the configuration's auth section): through the headless browser for a sign-in form, or with HTTP Basic, a token, or headers. The session goes with every request to the target. It runs at the passive level.

## References

- [OWASP ASVS 5.0 - V6.3.6](https://github.com/OWASP/ASVS/blob/v5.0.0/5.0/en/0x15-V6-Authentication.md)
- [CWE-308](https://cwe.mitre.org/data/definitions/308.html)

## Related findings

- [Short One-Time or Recovery Codes](/rules/auth.mfa.weak-code/) (`auth.mfa.weak-code`)

[All rules](/rules/) · [Suppressing a finding](/ci/#accepting-findings-ignore-rules)
{% endraw %}
