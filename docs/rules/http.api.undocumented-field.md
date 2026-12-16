---
layout: doc
title: "API Answer With Undocumented Sensitive Fields"
permalink: /rules/http.api.undocumented-field/
section: reference
rule: http.api.undocumented-field
description: "An API operation answered with fields its OpenAPI response schema doesn't document, with names of an account's rights or state, internal notes, credentials, or personal data."
---
<!-- Generated from the rule catalog by scripts/update-site-data.sh; edit internal/rules/catalog instead. -->
{% raw %}
<p class="rule-meta"><code>http.api.undocumented-field</code> <span class="badge sev-medium">medium</span> <a class="badge" href="https://cwe.mitre.org/data/definitions/213.html">CWE-213</a> <a class="badge" href="https://cwe.mitre.org/data/definitions/200.html">CWE-200</a></p>

## What it means

An API operation answered with fields its OpenAPI response schema doesn't document, with names of an account's rights or state, internal notes, credentials, or personal data. The API returns more of its records than it means to, usually a database object serialized whole: every caller gets them, and the client that hides them on screen hides nothing from whoever reads the answer.

## How to fix it

Build answers from an explicit list of fields for each operation (a response model or serializer), not from the stored object; and check in CI that answers match the response schema (a contract test).

## How yawast finds it

The [`http.api-spec`](/checks/#http.api-spec) check (API answers against its description, and older API versions): Compares GET operations' answers with their OpenAPI response schemas and reports undocumented fields with sensitive names; and asks for API paths at older versions (/v1/ beside /v2/), reporting those still answering, and those answering without credentials where the current version refuses. It runs at the safe level.

## References

- [OWASP API Security Top 10 - API3:2023 Broken Object Property Level Authorization](https://owasp.org/API-Security/editions/2023/en/0xa3-broken-object-property-level-authorization/)
- [CWE-213](https://cwe.mitre.org/data/definitions/213.html)
- [CWE-200](https://cwe.mitre.org/data/definitions/200.html)

## Related findings

- [Older API Version Still Served](/rules/http.api.old-version/) (`http.api.old-version`)
- [Older API Version Answers Without Credentials](/rules/http.api.old-version-unauthenticated/) (`http.api.old-version-unauthenticated`)

[All rules](/rules/) · [Suppressing a finding](/ci/#accepting-findings-ignore-rules)
{% endraw %}
