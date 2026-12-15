---
layout: doc
title: "No Way to Revoke the Applications a User Authorized"
permalink: /rules/auth.oauth.no-grant-revocation/
section: reference
rule: auth.oauth.no-grant-revocation
description: "The site is an OAuth authorization server (it publishes its own discovery document), and the signed-in crawl saw no page of the applications a user authorized, or of their tokens, to revoke them."
---
<!-- Generated from the rule catalog by scripts/update-site-data.sh; edit internal/rules/catalog instead. -->
{% raw %}
<p class="rule-meta"><code>auth.oauth.no-grant-revocation</code> <span class="badge sev-low">low</span> <a class="badge" href="https://cwe.mitre.org/data/definitions/613.html">CWE-613</a></p>

## What it means

The site is an OAuth authorization server (it publishes its own discovery document), and the signed-in crawl saw no page of the applications a user authorized, or of their tokens, to revoke them. A user who authorized an application they no longer trust can't take its access back. OWASP ASVS asks that refresh tokens and reference access tokens be revocable by the user in the authorization server's interface (V10.4.9). Tentative: the page may be one the crawl didn't reach.

## How to fix it

List the applications each user authorized, with a way to revoke each grant and its tokens.

## How yawast finds it

The [`auth.account-security`](/checks/#auth.account-security) check (Account security features): From a signed-in crawl (and the usual account pages, fetched signed in), reports no list of the account's sessions, no second factor to set up, and, on an OAuth authorization server, no page to revoke the applications or tokens a user authorized (each tentative). It runs at the safe level.

## References

- [OWASP ASVS 5.0 - V10.4.9](https://github.com/OWASP/ASVS/blob/v5.0.0/5.0/en/0x19-V10-OAuth-and-OIDC.md)
- [CWE-613](https://cwe.mitre.org/data/definitions/613.html)

## Related findings

- [No Second Factor Offered](/rules/auth.mfa.not-offered/) (`auth.mfa.not-offered`)
- [No List of the Account's Sessions](/rules/auth.session.no-session-list/) (`auth.session.no-session-list`)

[All rules](/rules/) · [Suppressing a finding](/ci/#accepting-findings-ignore-rules)
{% endraw %}
