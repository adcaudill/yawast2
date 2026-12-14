---
layout: doc
title: "OAuth Provider Matches Redirect URIs Loosely"
permalink: /rules/auth.oauth.redirect-uri-loose/
section: reference
rule: auth.oauth.redirect-uri-loose
description: "The provider took redirect URIs for the site's client that aren't the registered one but stay near it: a subdomain, another port, an extra path, path traversal, or plain HTTP."
---
<!-- Generated from the rule catalog by scripts/update-site-data.sh; edit internal/rules/catalog instead. -->
{% raw %}
<p class="rule-meta"><code>auth.oauth.redirect-uri-loose</code> <span class="badge sev-medium">medium</span> <a class="badge" href="https://cwe.mitre.org/data/definitions/601.html">CWE-601</a></p>

## What it means

The provider took redirect URIs for the site's client that aren't the registered one but stay near it: a subdomain, another port, an extra path, path traversal, or plain HTTP. With any open redirect, script injection, or attacker-controlled page within that reach, the authorization code (or token) can be sent there and stolen.

## How to fix it

Compare redirect URIs with the client's registered ones exactly, as strings, including the scheme, port, and path (RFC 9700).

## How yawast finds it

The [`auth.oauth`](/checks/#auth.oauth) check (OAuth 2.0 and OpenID Connect): Finds the authorization requests the site sends browsers to (in its pages, redirects, and sign-in links) and the provider's metadata; reports a request without state or PKCE, a provider offering the implicit flow, the password grant, plain PKCE, or open client registration; and asks the provider for codes sent to redirect URIs other than the client's. It runs at the safe level.

## References

- [RFC 9700 - OAuth 2.0 Security Best Current Practice, 4.1](https://www.rfc-editor.org/rfc/rfc9700#section-4.1)
- [CWE-601](https://cwe.mitre.org/data/definitions/601.html)

## Related findings

- [OAuth Clients Authenticate Only With Shared Secrets](/rules/auth.oauth.client-auth-shared-secret/) (`auth.oauth.client-auth-shared-secret`)
- [OAuth Implicit Flow](/rules/auth.oauth.implicit/) (`auth.oauth.implicit`)
- [OAuth Provider Without Issuer Identification (Mix-Up Defense)](/rules/auth.oauth.no-iss-parameter/) (`auth.oauth.no-iss-parameter`)
- [OAuth Provider Without Sender-Constrained Tokens](/rules/auth.oauth.no-sender-constrained-tokens/) (`auth.oauth.no-sender-constrained-tokens`)
- [OAuth Client Registration Open to Anyone](/rules/auth.oauth.open-registration/) (`auth.oauth.open-registration`)
- [OAuth Provider Doesn't Require Pushed Authorization Requests](/rules/auth.oauth.par-not-required/) (`auth.oauth.par-not-required`)
- [OAuth Password Grant Offered](/rules/auth.oauth.password-grant/) (`auth.oauth.password-grant`)
- [OAuth Request Without PKCE](/rules/auth.oauth.pkce-missing/) (`auth.oauth.pkce-missing`)
- [OAuth Uses Plain PKCE](/rules/auth.oauth.pkce-plain/) (`auth.oauth.pkce-plain`)
- [OAuth Provider Sends Codes to Another Site](/rules/auth.oauth.redirect-uri/) (`auth.oauth.redirect-uri`)
- [OAuth Request Without State](/rules/auth.oauth.state-missing/) (`auth.oauth.state-missing`)

[All rules](/rules/) · [Suppressing a finding](/ci/#accepting-findings-ignore-rules)
{% endraw %}
