---
layout: doc
title: "API Operation Answered Without Credentials"
permalink: /rules/auth.api.unauthenticated/
section: reference
rule: auth.api.unauthenticated
description: "An API operation that needs credentials answered without any, as it does with them: its OpenAPI description says it needs credentials (its security requirement), or the app sends it with a token and the answer holds the scan's account."
---
<!-- Generated from the rule catalog by scripts/update-site-data.sh; edit internal/rules/catalog instead. -->
{% raw %}
<p class="rule-meta"><code>auth.api.unauthenticated</code> <span class="badge sev-high">high</span> <a class="badge" href="https://cwe.mitre.org/data/definitions/306.html">CWE-306</a> <a class="badge" href="https://cwe.mitre.org/data/definitions/862.html">CWE-862</a></p>

## What it means

An API operation that needs credentials answered without any, as it does with them: its OpenAPI description says it needs credentials (its security requirement), or the app sends it with a token and the answer holds the scan's account. Anyone can call it and get the data. The check that should run on every operation (a middleware, a decorator, a route group) was left off this one, or doesn't cover its path.

## How to fix it

Require authentication by default for the whole API and opt out the few public operations explicitly, rather than adding the check route by route; and test each operation without credentials in CI.

## How yawast finds it

The [`auth.api-access`](/checks/#auth.api-access) check (API calls without credentials, or with made-up ones): Sends the GET operations an OpenAPI document says need credentials, and the API requests the app's scripts made with a token or key, without credentials and with a made-up token or key: answered as with the scan's credentials is missing authentication; refused without and answered with a made-up one is a credential never checked. It runs at the safe level.

## References

- [OWASP API Security Top 10 - API2:2023 Broken Authentication](https://owasp.org/API-Security/editions/2023/en/0xa2-broken-authentication/)
- [OWASP API Security Top 10 - API5:2023 Broken Function Level Authorization](https://owasp.org/API-Security/editions/2023/en/0xa5-broken-function-level-authorization/)
- [CWE-306](https://cwe.mitre.org/data/definitions/306.html)
- [CWE-862](https://cwe.mitre.org/data/definitions/862.html)

## Related findings

- [API Accepts a Made-up Credential](/rules/auth.api.fake-credential/) (`auth.api.fake-credential`)
- [API Description Requires Credentials the API Doesn't](/rules/http.api.spec-security-mismatch/) (`http.api.spec-security-mismatch`)

[All rules](/rules/) · [Suppressing a finding](/ci/#accepting-findings-ignore-rules)
{% endraw %}
