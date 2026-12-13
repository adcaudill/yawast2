---
layout: doc
title: "OAuth Client Doesn't Check State"
permalink: /rules/auth.oauth.state-unchecked/
section: reference
rule: auth.oauth.state-unchecked
description: "The client's callback signed in with a state value it never sent."
---
<!-- Generated from the rule catalog by scripts/update-site-data.sh; edit internal/rules/catalog instead. -->
{% raw %}
<p class="rule-meta"><code>auth.oauth.state-unchecked</code> <span class="badge sev-medium">medium</span> <a class="badge" href="https://cwe.mitre.org/data/definitions/352.html">CWE-352</a></p>

## What it means

The client's callback signed in with a state value it never sent. It sends a state but doesn't compare it with the one it stored, so it can't tell a sign-in it started from one an attacker started: an attacker can sign a victim into the attacker's account (login CSRF), and receive what the victim saves there.

## How to fix it

Store the state with the browser's session when starting the flow, and refuse a callback whose state doesn't match it exactly; use each state once.

## How yawast finds it

The [`auth.oauth-flow`](/checks/#auth.oauth-flow) check (OAuth flows end to end): Signs in through the site's OAuth flows with the scan's account, holds the provider's redirect back to the client, and sends it twice, with another state, and into another session; for public clients, exchanges codes without the PKCE verifier and twice. Needs an account that signs in through the provider. It runs at the intrusive level.

## References

- [RFC 9700 - OAuth 2.0 Security Best Current Practice, 4.7](https://www.rfc-editor.org/rfc/rfc9700#section-4.7)
- [CWE-352](https://cwe.mitre.org/data/definitions/352.html)

## Related findings

- [OAuth Code Not Bound to the Session That Asked for It](/rules/auth.oauth.code-injection/) (`auth.oauth.code-injection`)
- [OAuth Authorization Code Accepted Twice](/rules/auth.oauth.code-reuse/) (`auth.oauth.code-reuse`)
- [OAuth Provider Doesn't Enforce PKCE](/rules/auth.oauth.pkce-not-enforced/) (`auth.oauth.pkce-not-enforced`)

[All rules](/rules/) · [Suppressing a finding](/ci/#accepting-findings-ignore-rules)
{% endraw %}
