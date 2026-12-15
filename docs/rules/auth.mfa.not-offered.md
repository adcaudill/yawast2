---
layout: doc
title: "No Second Factor Offered"
permalink: /rules/auth.mfa.not-offered/
section: reference
rule: auth.mfa.not-offered
description: "The signed-in crawl saw no way to set up a second factor (an authenticator app, a security key, a passkey), and the scan's accounts sign in with a password alone."
---
<!-- Generated from the rule catalog by scripts/update-site-data.sh; edit internal/rules/catalog instead. -->
{% raw %}
<p class="rule-meta"><code>auth.mfa.not-offered</code> <span class="badge sev-medium">medium</span> <a class="badge" href="https://cwe.mitre.org/data/definitions/308.html">CWE-308</a></p>

## What it means

The signed-in crawl saw no way to set up a second factor (an authenticator app, a security key, a passkey), and the scan's accounts sign in with a password alone. A stolen or guessed password is then enough to take the account. OWASP ASVS asks that multi-factor authentication be used (V6.3.3). Tentative: the settings may be on a page the crawl didn't reach.

## How to fix it

Offer an authenticator app (TOTP), security keys, or passkeys as a second factor, and require it for privileged accounts.

## How yawast finds it

The [`auth.account-security`](/checks/#auth.account-security) check (Account security features): From a signed-in crawl (and the usual account pages, fetched signed in), reports no list of the account's sessions, no second factor to set up, and, on an OAuth authorization server, no page to revoke the applications or tokens a user authorized (each tentative). It runs at the safe level.

## References

- [OWASP ASVS 5.0 - V6.3.3](https://github.com/OWASP/ASVS/blob/v5.0.0/5.0/en/0x15-V6-Authentication.md)
- [CWE-308](https://cwe.mitre.org/data/definitions/308.html)

## Related findings

- [No Way to Revoke the Applications a User Authorized](/rules/auth.oauth.no-grant-revocation/) (`auth.oauth.no-grant-revocation`)
- [No List of the Account's Sessions](/rules/auth.session.no-session-list/) (`auth.session.no-session-list`)

[All rules](/rules/) · [Suppressing a finding](/ci/#accepting-findings-ignore-rules)
{% endraw %}
