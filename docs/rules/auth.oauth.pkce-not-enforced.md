---
layout: doc
title: "OAuth Provider Doesn't Enforce PKCE"
permalink: /rules/auth.oauth.pkce-not-enforced/
section: reference
rule: auth.oauth.pkce-not-enforced
description: "For a public client (one the token endpoint serves without a secret), the provider exchanged a code that was asked for with a PKCE challenge without the matching verifier."
---
<!-- Generated from the rule catalog by scripts/update-site-data.sh; edit internal/rules/catalog instead. -->
{% raw %}
<p class="rule-meta"><code>auth.oauth.pkce-not-enforced</code> <span class="badge sev-high">high</span> <a class="badge" href="https://cwe.mitre.org/data/definitions/345.html">CWE-345</a></p>

## What it means

For a public client (one the token endpoint serves without a secret), the provider exchanged a code that was asked for with a PKCE challenge without the matching verifier. PKCE is all that protects a public client's codes; without it being checked, anyone who intercepts a code can exchange it for the user's tokens.

## How to fix it

Have the provider check the code verifier against the challenge for every code asked for with one, and require PKCE (S256) for public clients.

## How yawast finds it

The [`auth.oauth-flow`](/checks/#auth.oauth-flow) check (OAuth flows end to end): Signs in through the site's OAuth flows with the scan's account, holds the provider's redirect back to the client, and sends it twice, with another state, and into another session; for public clients, exchanges codes without the PKCE verifier and twice. Needs an account that signs in through the provider. It runs at the intrusive level.

## References

- [RFC 7636 section 4.6](https://www.rfc-editor.org/rfc/rfc7636#section-4.6)
- [CWE-345](https://cwe.mitre.org/data/definitions/345.html)

## Related findings

- [OAuth Code Not Bound to the Session That Asked for It](/rules/auth.oauth.code-injection/) (`auth.oauth.code-injection`)
- [OAuth Authorization Code Accepted Twice](/rules/auth.oauth.code-reuse/) (`auth.oauth.code-reuse`)
- [OAuth Client Doesn't Check State](/rules/auth.oauth.state-unchecked/) (`auth.oauth.state-unchecked`)

[All rules](/rules/) · [Suppressing a finding](/ci/#accepting-findings-ignore-rules)
{% endraw %}
