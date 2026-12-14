---
layout: doc
title: "OAuth Provider Without Sender-Constrained Tokens"
permalink: /rules/auth.oauth.no-sender-constrained-tokens/
section: reference
rule: auth.oauth.no-sender-constrained-tokens
description: "The site's authorization server offers neither DPoP (RFC 9449) nor certificate-bound access tokens (mutual TLS, RFC 8705), so its access tokens are bearer tokens: whoever obtains one (from a log, a leak, or a compromised client) can use it."
---
<!-- Generated from the rule catalog by scripts/update-site-data.sh; edit internal/rules/catalog instead. -->
{% raw %}
<p class="rule-meta"><code>auth.oauth.no-sender-constrained-tokens</code> <span class="badge sev-info">info</span> <a class="badge" href="https://cwe.mitre.org/data/definitions/294.html">CWE-294</a></p>

## What it means

The site's authorization server offers neither DPoP (RFC 9449) nor certificate-bound access tokens (mutual TLS, RFC 8705), so its access tokens are bearer tokens: whoever obtains one (from a log, a leak, or a compromised client) can use it. OWASP ASVS asks for sender-constrained tokens at level 3 (V10.3.5, V10.4.14).

## How to fix it

Support DPoP or mutual-TLS-bound access tokens, advertise them in the metadata, and require them for clients that handle sensitive data.

## How yawast finds it

The [`auth.oauth`](/checks/#auth.oauth) check (OAuth 2.0 and OpenID Connect): Finds the authorization requests the site sends browsers to (in its pages, redirects, and sign-in links) and the provider's metadata; reports a request without state or PKCE, a provider offering the implicit flow, the password grant, plain PKCE, or open client registration; and asks the provider for codes sent to redirect URIs other than the client's. It runs at the safe level.

## References

- [RFC 9449 - OAuth 2.0 Demonstrating Proof of Possession (DPoP)](https://www.rfc-editor.org/rfc/rfc9449)
- [CWE-294](https://cwe.mitre.org/data/definitions/294.html)

## Related findings

- [OAuth Clients Authenticate Only With Shared Secrets](/rules/auth.oauth.client-auth-shared-secret/) (`auth.oauth.client-auth-shared-secret`)
- [OAuth Implicit Flow](/rules/auth.oauth.implicit/) (`auth.oauth.implicit`)
- [OAuth Provider Without Issuer Identification (Mix-Up Defense)](/rules/auth.oauth.no-iss-parameter/) (`auth.oauth.no-iss-parameter`)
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
