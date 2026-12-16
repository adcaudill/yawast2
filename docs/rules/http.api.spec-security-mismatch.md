---
layout: doc
title: "API Description Requires Credentials the API Doesn't"
permalink: /rules/http.api.spec-security-mismatch/
section: reference
rule: http.api.spec-security-mismatch
description: "The API's OpenAPI description says this operation needs credentials (its security requirement), and the API answered it without any, with data."
---
<!-- Generated from the rule catalog by scripts/update-site-data.sh; edit internal/rules/catalog instead. -->
{% raw %}
<p class="rule-meta"><code>http.api.spec-security-mismatch</code> <span class="badge sev-low">low</span> <a class="badge" href="https://cwe.mitre.org/data/definitions/1059.html">CWE-1059</a></p>

## What it means

The API's OpenAPI description says this operation needs credentials (its security requirement), and the API answered it without any, with data. Either the operation is public by design and the description is wrong (it puts a security requirement on every operation, public ones too), or the API forgot the check. Nothing else here says the data is private, so it isn't reported as missing authentication; a description that says the opposite of what the API does misleads its clients, and the reviews and tests built from it.

## How to fix it

Decide whether the operation is public. If it is, mark it so in the description (security: []); if not, require credentials for it, as the description says.

## How yawast finds it

The [`auth.api-access`](/checks/#auth.api-access) check (API calls without credentials, or with made-up ones): Sends the GET operations an OpenAPI document says need credentials, and the API requests the app's scripts made with a token or key, without credentials and with a made-up token or key: answered as with the scan's credentials is missing authentication; refused without and answered with a made-up one is a credential never checked. It runs at the safe level.

## References

- [OpenAPI Specification - Security Requirement Object](https://spec.openapis.org/oas/v3.1.0#security-requirement-object)
- [CWE-1059](https://cwe.mitre.org/data/definitions/1059.html)

## Related findings

- [API Accepts a Made-up Credential](/rules/auth.api.fake-credential/) (`auth.api.fake-credential`)
- [API Operation Answered Without Credentials](/rules/auth.api.unauthenticated/) (`auth.api.unauthenticated`)

[All rules](/rules/) · [Suppressing a finding](/ci/#accepting-findings-ignore-rules)
{% endraw %}
