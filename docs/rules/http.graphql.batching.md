---
layout: doc
title: "GraphQL Query Batching Allowed"
permalink: /rules/http.graphql.batching/
section: reference
rule: http.graphql.batching
description: "The endpoint runs an array of operations sent as one request."
---
<!-- Generated from the rule catalog by scripts/update-site-data.sh; edit internal/rules/catalog instead. -->
{% raw %}
<p class="rule-meta"><code>http.graphql.batching</code> <span class="badge sev-low">low</span> <a class="badge" href="https://cwe.mitre.org/data/definitions/799.html">CWE-799</a></p>

## What it means

The endpoint runs an array of operations sent as one request. A rate limit counted per request (sign-in attempts, one-time codes, coupon checks) is then bypassed by sending hundreds of operations at once.

## How to fix it

Turn batching off unless a client needs it (allowBatchedHttpRequests: false is Apollo Server's default; batch: false in graphene-django), or limit the operations in a batch and count each one against rate limits. Aliases do the same within one operation: limit them too (for example GraphQL Armor's maxAliases), and rate-limit sensitive mutations by what they act on, not by request.

## How yawast finds it

The [`http.graphql`](/checks/#http.graphql) check (GraphQL): Looks for GraphQL endpoints at common paths and crawled URLs, checks whether they answer introspection queries, suggest field names, serve an IDE, batch operations, or run mutations sent as a form or over GET (CSRF), and makes the arguments of the schema's queries injection points. It runs at the safe level.

## References

- [OWASP GraphQL Cheat Sheet - Batching attacks](https://cheatsheetseries.owasp.org/cheatsheets/GraphQL_Cheat_Sheet.html#batching-attacks)
- [CWE-799](https://cwe.mitre.org/data/definitions/799.html)

## Related findings

- [GraphQL Mutations Accepted Cross-Site (CSRF)](/rules/http.graphql.csrf/) (`http.graphql.csrf`)
- [GraphQL IDE Exposed](/rules/http.graphql.ide/) (`http.graphql.ide`)
- [GraphQL Introspection Enabled](/rules/http.graphql.introspection/) (`http.graphql.introspection`)
- [GraphQL Without a Query Depth Limit](/rules/http.graphql.no-depth-limit/) (`http.graphql.no-depth-limit`)
- [GraphQL Field Suggestions with Introspection Disabled](/rules/http.graphql.suggestions/) (`http.graphql.suggestions`)

[All rules](/rules/) · [Suppressing a finding](/ci/#accepting-findings-ignore-rules)
{% endraw %}
