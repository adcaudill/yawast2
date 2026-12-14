---
layout: doc
title: "OAuth Request Without PKCE"
permalink: /rules/auth.oauth.pkce-missing/
section: reference
rule: auth.oauth.pkce-missing
description: "The site asks the provider for an authorization code without a PKCE code challenge."
---
<!-- Generated from the rule catalog by scripts/update-site-data.sh; edit internal/rules/catalog instead. -->
{% raw %}
<p class="rule-meta"><code>auth.oauth.pkce-missing</code> <span class="badge sev-low">low</span> <a class="badge" href="https://cwe.mitre.org/data/definitions/345.html">CWE-345</a></p>

## What it means

The site asks the provider for an authorization code without a PKCE code challenge. A code intercepted on its way back (a leaky redirect, a malicious app registering the same scheme, a log) can then be exchanged for tokens by whoever has it. RFC 9700 asks every client to use PKCE, and public clients (single-page and mobile apps) have nothing else.

## How to fix it

Send an S256 code_challenge with each authorization request, and the verifier with the token request; have the provider require it.

## How yawast finds it

The [`auth.oauth`](/checks/#auth.oauth) check (OAuth 2.0 and OpenID Connect): Finds the authorization requests the site sends browsers to (in its pages, redirects, and sign-in links) and the provider's metadata; reports a request without state or PKCE, a provider offering the implicit flow, the password grant, plain PKCE, or open client registration; and asks the provider for codes sent to redirect URIs other than the client's. It runs at the safe level.

## References

- [RFC 7636 - Proof Key for Code Exchange](https://www.rfc-editor.org/rfc/rfc7636)
- [RFC 9700 - OAuth 2.0 Security Best Current Practice, 2.1.1](https://www.rfc-editor.org/rfc/rfc9700#section-2.1.1)
- [CWE-345](https://cwe.mitre.org/data/definitions/345.html)

## Related findings

- [OAuth Clients Authenticate Only With Shared Secrets](/rules/auth.oauth.client-auth-shared-secret/) (`auth.oauth.client-auth-shared-secret`)
- [OAuth Implicit Flow](/rules/auth.oauth.implicit/) (`auth.oauth.implicit`)
- [OAuth Provider Without Issuer Identification (Mix-Up Defense)](/rules/auth.oauth.no-iss-parameter/) (`auth.oauth.no-iss-parameter`)
- [OAuth Provider Without Sender-Constrained Tokens](/rules/auth.oauth.no-sender-constrained-tokens/) (`auth.oauth.no-sender-constrained-tokens`)
- [OAuth Client Registration Open to Anyone](/rules/auth.oauth.open-registration/) (`auth.oauth.open-registration`)
- [OAuth Provider Doesn't Require Pushed Authorization Requests](/rules/auth.oauth.par-not-required/) (`auth.oauth.par-not-required`)
- [OAuth Password Grant Offered](/rules/auth.oauth.password-grant/) (`auth.oauth.password-grant`)
- [OAuth Uses Plain PKCE](/rules/auth.oauth.pkce-plain/) (`auth.oauth.pkce-plain`)
- [OAuth Provider Sends Codes to Another Site](/rules/auth.oauth.redirect-uri/) (`auth.oauth.redirect-uri`)
- [OAuth Provider Matches Redirect URIs Loosely](/rules/auth.oauth.redirect-uri-loose/) (`auth.oauth.redirect-uri-loose`)
- [OAuth Request Without State](/rules/auth.oauth.state-missing/) (`auth.oauth.state-missing`)

[All rules](/rules/) · [Suppressing a finding](/ci/#accepting-findings-ignore-rules)
{% endraw %}
