---
layout: doc
title: "OAuth Clients Authenticate Only With Shared Secrets"
permalink: /rules/auth.oauth.client-auth-shared-secret/
section: reference
rule: auth.oauth.client-auth-shared-secret
description: "The site's authorization server offers only shared-secret client authentication at its token endpoint (client_secret_basic, client_secret_post, client_secret_jwt, or none), never a key pair or a certificate."
---
<!-- Generated from the rule catalog by scripts/update-site-data.sh; edit internal/rules/catalog instead. -->
{% raw %}
<p class="rule-meta"><code>auth.oauth.client-auth-shared-secret</code> <span class="badge sev-info">info</span> <a class="badge" href="https://cwe.mitre.org/data/definitions/287.html">CWE-287</a></p>

## What it means

The site's authorization server offers only shared-secret client authentication at its token endpoint (client_secret_basic, client_secret_post, client_secret_jwt, or none), never a key pair or a certificate. A shared secret is stored on both sides and can leak from either. OWASP ASVS asks for authentication by public-key cryptography at level 3 (V10.4.16).

## How to fix it

Support private_key_jwt or mutual TLS (tls_client_auth, self_signed_tls_client_auth) client authentication, and move confidential clients to it.

## How yawast finds it

The [`auth.oauth`](/checks/#auth.oauth) check (OAuth 2.0 and OpenID Connect): Finds the authorization requests the site sends browsers to (in its pages, redirects, and sign-in links) and the provider's metadata; reports a request without state or PKCE, a provider offering the implicit flow, the password grant, plain PKCE, or open client registration; and asks the provider for codes sent to redirect URIs other than the client's. It runs at the safe level.

## References

- [RFC 7523 - JWT Profile for OAuth 2.0 Client Authentication](https://www.rfc-editor.org/rfc/rfc7523)
- [CWE-287](https://cwe.mitre.org/data/definitions/287.html)

## Related findings

- [OAuth Implicit Flow](/rules/auth.oauth.implicit/) (`auth.oauth.implicit`)
- [OAuth Provider Without Issuer Identification (Mix-Up Defense)](/rules/auth.oauth.no-iss-parameter/) (`auth.oauth.no-iss-parameter`)
- [OAuth Provider Without Sender-Constrained Tokens](/rules/auth.oauth.no-sender-constrained-tokens/) (`auth.oauth.no-sender-constrained-tokens`)
- [OAuth Client Registration Open to Anyone](/rules/auth.oauth.open-registration/) (`auth.oauth.open-registration`)
- [OAuth Provider Doesn't Require Pushed Authorization Requests](/rules/auth.oauth.par-not-required/) (`auth.oauth.par-not-required`)
- [OAuth Password Grant Offered](/rules/auth.oauth.password-grant/) (`auth.oauth.password-grant`)
- [OAuth Request Without PKCE](/rules/auth.oauth.pkce-missing/) (`auth.oauth.pkce-missing`)
- [OAuth Uses Plain PKCE](/rules/auth.oauth.pkce-plain/) (`auth.oauth.pkce-plain`)
- [OAuth Provider Sends Codes to Another Site](/rules/auth.oauth.redirect-uri/) (`auth.oauth.redirect-uri`)
- [OAuth Provider Matches Redirect URIs Loosely](/rules/auth.oauth.redirect-uri-loose/) (`auth.oauth.redirect-uri-loose`)
- [OAuth Request Without State](/rules/auth.oauth.state-missing/) (`auth.oauth.state-missing`)

[All rules](/rules/) · [Suppressing a finding](/ci/#accepting-findings-ignore-rules)
{% endraw %}
