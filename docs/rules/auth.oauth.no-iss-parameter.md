---
layout: doc
title: "OAuth Provider Without Issuer Identification (Mix-Up Defense)"
permalink: /rules/auth.oauth.no-iss-parameter/
section: reference
rule: auth.oauth.no-iss-parameter
description: "The site's authorization server doesn't say, in its metadata, that its authorization responses name the issuer (the iss parameter of RFC 9207)."
---
<!-- Generated from the rule catalog by scripts/update-site-data.sh; edit internal/rules/catalog instead. -->
{% raw %}
<p class="rule-meta"><code>auth.oauth.no-iss-parameter</code> <span class="badge sev-low">low</span> <a class="badge" href="https://cwe.mitre.org/data/definitions/345.html">CWE-345</a></p>

## What it means

The site's authorization server doesn't say, in its metadata, that its authorization responses name the issuer (the iss parameter of RFC 9207). A client that uses more than one provider then can't tell which one a response came from, and an attacker's provider can trick it into sending a code from the honest provider to the attacker (a mix-up attack). OWASP ASVS asks clients to defend against mix-up (V10.2.2), which needs this from the provider.

## How to fix it

Return iss in every authorization response, set authorization_response_iss_parameter_supported to true in the metadata, and have clients check it.

## How yawast finds it

The [`auth.oauth`](/checks/#auth.oauth) check (OAuth 2.0 and OpenID Connect): Finds the authorization requests the site sends browsers to (in its pages, redirects, and sign-in links) and the provider's metadata; reports a request without state or PKCE, a provider offering the implicit flow, the password grant, plain PKCE, or open client registration; and asks the provider for codes sent to redirect URIs other than the client's. It runs at the safe level.

## References

- [RFC 9207 - OAuth 2.0 Authorization Server Issuer Identification](https://www.rfc-editor.org/rfc/rfc9207)
- [CWE-345](https://cwe.mitre.org/data/definitions/345.html)

## Related findings

- [OAuth Clients Authenticate Only With Shared Secrets](/rules/auth.oauth.client-auth-shared-secret/) (`auth.oauth.client-auth-shared-secret`)
- [OAuth Implicit Flow](/rules/auth.oauth.implicit/) (`auth.oauth.implicit`)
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
