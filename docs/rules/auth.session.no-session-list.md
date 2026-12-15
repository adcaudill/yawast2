---
layout: doc
title: "No List of the Account's Sessions"
permalink: /rules/auth.session.no-session-list/
section: reference
rule: auth.session.no-session-list
description: "The signed-in crawl saw no page listing the account's sessions or devices (\"Active sessions\", \"Device activity\", \"Log out of other sessions\")."
---
<!-- Generated from the rule catalog by scripts/update-site-data.sh; edit internal/rules/catalog instead. -->
{% raw %}
<p class="rule-meta"><code>auth.session.no-session-list</code> <span class="badge sev-low">low</span> <a class="badge" href="https://cwe.mitre.org/data/definitions/613.html">CWE-613</a></p>

## What it means

The signed-in crawl saw no page listing the account's sessions or devices ("Active sessions", "Device activity", "Log out of other sessions"). Without one, a user can't see that someone else is signed in as them, or end that session. OWASP ASVS asks that users be able to view and end their active sessions (V7.5.2). Tentative: the page may be one the crawl didn't reach.

## How to fix it

Show the account's active sessions (device, place, time) on its settings, with a way to end any or all of them after the password (or another factor) is given again.

## How yawast finds it

The [`auth.account-security`](/checks/#auth.account-security) check (Account security features): From a signed-in crawl (and the usual account pages, fetched signed in), reports no list of the account's sessions, no second factor to set up, and, on an OAuth authorization server, no page to revoke the applications or tokens a user authorized (each tentative). It runs at the safe level.

## References

- [OWASP ASVS 5.0 - V7.5.2](https://github.com/OWASP/ASVS/blob/v5.0.0/5.0/en/0x16-V7-Session-Management.md)
- [CWE-613](https://cwe.mitre.org/data/definitions/613.html)

## Related findings

- [No Second Factor Offered](/rules/auth.mfa.not-offered/) (`auth.mfa.not-offered`)
- [No Way to Revoke the Applications a User Authorized](/rules/auth.oauth.no-grant-revocation/) (`auth.oauth.no-grant-revocation`)

[All rules](/rules/) · [Suppressing a finding](/ci/#accepting-findings-ignore-rules)
{% endraw %}
