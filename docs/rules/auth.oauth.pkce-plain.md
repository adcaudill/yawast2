---
layout: doc
title: "OAuth Uses Plain PKCE"
permalink: /rules/auth.oauth.pkce-plain/
section: reference
rule: auth.oauth.pkce-plain
description: "The client sends its PKCE challenge as the verifier itself (method plain), or the provider offers that method."
---
<!-- Generated from the rule catalog by scripts/update-site-data.sh; edit internal/rules/catalog instead. -->
{% raw %}
<p class="rule-meta"><code>auth.oauth.pkce-plain</code> <span class="badge sev-low">low</span> <a class="badge" href="https://cwe.mitre.org/data/definitions/345.html">CWE-345</a></p>

## What it means

The client sends its PKCE challenge as the verifier itself (method plain), or the provider offers that method. Anyone who sees the authorization request sees the verifier, so PKCE no longer protects a code intercepted afterwards.

## How to fix it

Use the S256 method, and have the provider refuse plain.

## How yawast finds it

The [`auth.oauth`](/checks/#auth.oauth) check (OAuth 2.0 and OpenID Connect): Finds the authorization requests the site sends browsers to (in its pages, redirects, and sign-in links) and the provider's metadata; reports a request without state or PKCE, a provider offering the implicit flow, the password grant, plain PKCE, or open client registration; and asks the provider for codes sent to redirect URIs other than the client's. It runs at the safe level.

## References

- [RFC 7636 section 4.2](https://www.rfc-editor.org/rfc/rfc7636#section-4.2)
- [CWE-345](https://cwe.mitre.org/data/definitions/345.html)

## Related findings

- [OAuth Clients Authenticate Only With Shared Secrets](/rules/auth.oauth.client-auth-shared-secret/) (`auth.oauth.client-auth-shared-secret`)
- [OAuth Implicit Flow](/rules/auth.oauth.implicit/) (`auth.oauth.implicit`)
- [OAuth Provider Without Issuer Identification (Mix-Up Defense)](/rules/auth.oauth.no-iss-parameter/) (`auth.oauth.no-iss-parameter`)
- [OAuth Provider Without Sender-Constrained Tokens](/rules/auth.oauth.no-sender-constrained-tokens/) (`auth.oauth.no-sender-constrained-tokens`)
- [OAuth Client Registration Open to Anyone](/rules/auth.oauth.open-registration/) (`auth.oauth.open-registration`)
- [OAuth Provider Doesn't Require Pushed Authorization Requests](/rules/auth.oauth.par-not-required/) (`auth.oauth.par-not-required`)
- [OAuth Password Grant Offered](/rules/auth.oauth.password-grant/) (`auth.oauth.password-grant`)
- [OAuth Request Without PKCE](/rules/auth.oauth.pkce-missing/) (`auth.oauth.pkce-missing`)
- [OAuth Provider Sends Codes to Another Site](/rules/auth.oauth.redirect-uri/) (`auth.oauth.redirect-uri`)
- [OAuth Provider Matches Redirect URIs Loosely](/rules/auth.oauth.redirect-uri-loose/) (`auth.oauth.redirect-uri-loose`)
- [OAuth Request Without State](/rules/auth.oauth.state-missing/) (`auth.oauth.state-missing`)

[All rules](/rules/) · [Suppressing a finding](/ci/#accepting-findings-ignore-rules)
{% endraw %}
