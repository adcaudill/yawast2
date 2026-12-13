---
layout: doc
title: "OAuth Code Not Bound to the Session That Asked for It"
permalink: /rules/auth.oauth.code-injection/
section: reference
rule: auth.oauth.code-injection
description: "A code the provider issued for one browser's sign-in signed in a second browser, in a sign-in that browser started itself (with its own state)."
---
<!-- Generated from the rule catalog by scripts/update-site-data.sh; edit internal/rules/catalog instead. -->
{% raw %}
<p class="rule-meta"><code>auth.oauth.code-injection</code> <span class="badge sev-high">high</span> <a class="badge" href="https://cwe.mitre.org/data/definitions/294.html">CWE-294</a> <a class="badge" href="https://cwe.mitre.org/data/definitions/345.html">CWE-345</a></p>

## What it means

A code the provider issued for one browser's sign-in signed in a second browser, in a sign-in that browser started itself (with its own state). Nothing ties the code to the session that asked for it, so an attacker who obtains a victim's code (a leaky redirect URI, a Referer, a log) can finish the sign-in in their own browser and be signed in as the victim. PKCE exists to stop this.

## How to fix it

Use PKCE: keep the code verifier with the browser's session, send it with the token request, and have the provider require it. Also check state, and use OpenID Connect's nonce for ID tokens.

## How yawast finds it

The [`auth.oauth-flow`](/checks/#auth.oauth-flow) check (OAuth flows end to end): Signs in through the site's OAuth flows with the scan's account, holds the provider's redirect back to the client, and sends it twice, with another state, and into another session; for public clients, exchanges codes without the PKCE verifier and twice. Needs an account that signs in through the provider. It runs at the intrusive level.

## References

- [RFC 9700 - OAuth 2.0 Security Best Current Practice, 4.5](https://www.rfc-editor.org/rfc/rfc9700#section-4.5)
- [CWE-294](https://cwe.mitre.org/data/definitions/294.html)
- [CWE-345](https://cwe.mitre.org/data/definitions/345.html)

## Related findings

- [OAuth Authorization Code Accepted Twice](/rules/auth.oauth.code-reuse/) (`auth.oauth.code-reuse`)
- [OAuth Provider Doesn't Enforce PKCE](/rules/auth.oauth.pkce-not-enforced/) (`auth.oauth.pkce-not-enforced`)
- [OAuth Client Doesn't Check State](/rules/auth.oauth.state-unchecked/) (`auth.oauth.state-unchecked`)

[All rules](/rules/) · [Suppressing a finding](/ci/#accepting-findings-ignore-rules)
{% endraw %}
