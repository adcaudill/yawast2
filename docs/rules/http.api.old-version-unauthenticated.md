---
layout: doc
title: "Older API Version Answers Without Credentials"
permalink: /rules/http.api.old-version-unauthenticated/
section: reference
rule: http.api.old-version-unauthenticated
description: "Without credentials, the current version of an API path refused the request, and an older version of the same path (/v1/ beside /v2/) answered it with data."
---
<!-- Generated from the rule catalog by scripts/update-site-data.sh; edit internal/rules/catalog instead. -->
{% raw %}
<p class="rule-meta"><code>http.api.old-version-unauthenticated</code> <span class="badge sev-high">high</span> <a class="badge" href="https://cwe.mitre.org/data/definitions/306.html">CWE-306</a> <a class="badge" href="https://cwe.mitre.org/data/definitions/1059.html">CWE-1059</a></p>

## What it means

Without credentials, the current version of an API path refused the request, and an older version of the same path (/v1/ beside /v2/) answered it with data. The older API skips the authentication the current one has: anyone can get the data through it.

## How to fix it

Take the older version down, or put it behind the same authentication as the current one; keep an inventory of the API versions each host serves.

## How yawast finds it

The [`http.api-spec`](/checks/#http.api-spec) check (API answers against its description, and older API versions): Compares GET operations' answers with their OpenAPI response schemas and reports undocumented fields with sensitive names; and asks for API paths at older versions (/v1/ beside /v2/), reporting those still answering, and those answering without credentials where the current version refuses. It runs at the safe level.

## References

- [OWASP API Security Top 10 - API9:2023 Improper Inventory Management](https://owasp.org/API-Security/editions/2023/en/0xa9-improper-inventory-management/)
- [CWE-306](https://cwe.mitre.org/data/definitions/306.html)
- [CWE-1059](https://cwe.mitre.org/data/definitions/1059.html)

## Related findings

- [Older API Version Still Served](/rules/http.api.old-version/) (`http.api.old-version`)
- [API Answer With Undocumented Sensitive Fields](/rules/http.api.undocumented-field/) (`http.api.undocumented-field`)

[All rules](/rules/) · [Suppressing a finding](/ci/#accepting-findings-ignore-rules)
{% endraw %}
