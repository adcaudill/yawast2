---
layout: doc
title: "Older API Version Still Served"
permalink: /rules/http.api.old-version/
section: reference
rule: http.api.old-version
description: "An API path at an older version (/v1/ beside /v2/) still answers with data, where a version that doesn't exist doesn't."
---
<!-- Generated from the rule catalog by scripts/update-site-data.sh; edit internal/rules/catalog instead. -->
{% raw %}
<p class="rule-meta"><code>http.api.old-version</code> <span class="badge sev-low">low</span> <a class="badge" href="https://cwe.mitre.org/data/definitions/1059.html">CWE-1059</a></p>

## What it means

An API path at an older version (/v1/ beside /v2/) still answers with data, where a version that doesn't exist doesn't. An API the current one replaced is still running, usually with the flaws the new one fixed, and outside what's maintained and monitored.

## How to fix it

Retire old API versions on a published schedule, or keep them to the same security fixes and checks as the current one; keep an inventory of what each host serves.

## How yawast finds it

The [`http.api-spec`](/checks/#http.api-spec) check (API answers against its description, and older API versions): Compares GET operations' answers with their OpenAPI response schemas and reports undocumented fields with sensitive names; and asks for API paths at older versions (/v1/ beside /v2/), reporting those still answering, and those answering without credentials where the current version refuses. It runs at the safe level.

## References

- [OWASP API Security Top 10 - API9:2023 Improper Inventory Management](https://owasp.org/API-Security/editions/2023/en/0xa9-improper-inventory-management/)
- [CWE-1059](https://cwe.mitre.org/data/definitions/1059.html)

## Related findings

- [Older API Version Answers Without Credentials](/rules/http.api.old-version-unauthenticated/) (`http.api.old-version-unauthenticated`)
- [API Answer With Undocumented Sensitive Fields](/rules/http.api.undocumented-field/) (`http.api.undocumented-field`)

[All rules](/rules/) · [Suppressing a finding](/ci/#accepting-findings-ignore-rules)
{% endraw %}
