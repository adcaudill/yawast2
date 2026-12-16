---
layout: doc
title: "API Accepts a Made-up Credential"
permalink: /rules/auth.api.fake-credential/
section: reference
rule: auth.api.fake-credential
description: "Without credentials the API refused the request; with a made-up one of the same kind (a random bearer token, API key, or Basic pair) it answered with data."
---
<!-- Generated from the rule catalog by scripts/update-site-data.sh; edit internal/rules/catalog instead. -->
{% raw %}
<p class="rule-meta"><code>auth.api.fake-credential</code> <span class="badge sev-high">high</span> <a class="badge" href="https://cwe.mitre.org/data/definitions/287.html">CWE-287</a> <a class="badge" href="https://cwe.mitre.org/data/definitions/306.html">CWE-306</a></p>

## What it means

Without credentials the API refused the request; with a made-up one of the same kind (a random bearer token, API key, or Basic pair) it answered with data. The API checks that a credential is present, and never checks that it's valid: anyone who sends any value is let in.

## How to fix it

Validate every credential on every request: look the API key or token up (or verify its signature and expiry), and refuse it when it isn't known. Make the authentication middleware fail closed when the lookup or verification fails.

## How yawast finds it

The [`auth.api-access`](/checks/#auth.api-access) check (API calls without credentials, or with made-up ones): Sends the GET operations an OpenAPI document says need credentials, and the API requests the app's scripts made with a token or key, without credentials and with a made-up token or key: answered as with the scan's credentials is missing authentication; refused without and answered with a made-up one is a credential never checked. It runs at the safe level.

## References

- [OWASP API Security Top 10 - API2:2023 Broken Authentication](https://owasp.org/API-Security/editions/2023/en/0xa2-broken-authentication/)
- [CWE-287](https://cwe.mitre.org/data/definitions/287.html)
- [CWE-306](https://cwe.mitre.org/data/definitions/306.html)

## Related findings

- [API Operation Answered Without Credentials](/rules/auth.api.unauthenticated/) (`auth.api.unauthenticated`)
- [API Description Requires Credentials the API Doesn't](/rules/http.api.spec-security-mismatch/) (`http.api.spec-security-mismatch`)

[All rules](/rules/) · [Suppressing a finding](/ci/#accepting-findings-ignore-rules)
{% endraw %}
