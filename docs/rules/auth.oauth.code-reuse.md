---
layout: doc
title: "OAuth Authorization Code Accepted Twice"
permalink: /rules/auth.oauth.code-reuse/
section: reference
rule: auth.oauth.code-reuse
description: "An authorization code was exchanged twice: sent to the client's callback a second time, it signed in again, or the provider's token endpoint issued a second token for it."
---
<!-- Generated from the rule catalog by scripts/update-site-data.sh; edit internal/rules/catalog instead. -->
{% raw %}
<p class="rule-meta"><code>auth.oauth.code-reuse</code> <span class="badge sev-high">high</span> <a class="badge" href="https://cwe.mitre.org/data/definitions/294.html">CWE-294</a></p>

## What it means

An authorization code was exchanged twice: sent to the client's callback a second time, it signed in again, or the provider's token endpoint issued a second token for it. A code that leaks (in a Referer, a proxy or server log, browser history) can be used again by whoever finds it, to sign in as the user. RFC 6749 says a code must be used once, and the provider should revoke the tokens issued for it when it's tried again.

## How to fix it

Have the provider refuse a code used before (and revoke what it issued); have the client refuse a callback whose state it already used.

## How yawast finds it

The [`auth.oauth-flow`](/checks/#auth.oauth-flow) check (OAuth flows end to end): Signs in through the site's OAuth flows with the scan's account, holds the provider's redirect back to the client, and sends it twice, with another state, and into another session; for public clients, exchanges codes without the PKCE verifier and twice. Needs an account that signs in through the provider. It runs at the intrusive level.

## References

- [RFC 6749 section 4.1.2](https://www.rfc-editor.org/rfc/rfc6749#section-4.1.2)
- [CWE-294](https://cwe.mitre.org/data/definitions/294.html)

## Related findings

- [OAuth Code Not Bound to the Session That Asked for It](/rules/auth.oauth.code-injection/) (`auth.oauth.code-injection`)
- [OAuth Provider Doesn't Enforce PKCE](/rules/auth.oauth.pkce-not-enforced/) (`auth.oauth.pkce-not-enforced`)
- [OAuth Client Doesn't Check State](/rules/auth.oauth.state-unchecked/) (`auth.oauth.state-unchecked`)

[All rules](/rules/) · [Suppressing a finding](/ci/#accepting-findings-ignore-rules)
{% endraw %}
