---
layout: doc
title: "GraphQL Introspection Enabled"
permalink: /rules/http.graphql.introspection/
section: reference
rule: http.graphql.introspection
description: "A GraphQL endpoint answers introspection queries, so anyone can download the API's complete schema: every query, mutation, type, and field, including administrative or deprecated operations the site's own clients never call."
---
<!-- Generated from the rule catalog by scripts/update-site-data.sh; edit internal/rules/catalog instead. -->
{% raw %}
<p class="rule-meta"><code>http.graphql.introspection</code> <span class="badge sev-low">low</span> <a class="badge" href="https://cwe.mitre.org/data/definitions/200.html">CWE-200</a></p>

## What it means

A GraphQL endpoint answers introspection queries, so anyone can download the API's complete schema: every query, mutation, type, and field, including administrative or deprecated operations the site's own clients never call. It is a map for finding authorization flaws and injection points. The evidence records the root types and the number of types in the schema.

## How to fix it

Disable introspection in production (for example, introspection: false in Apollo Server), or allow it only for authenticated developers; also consider query depth and cost limits.

## How yawast finds it

The [`http.graphql`](/checks/#http.graphql) check (GraphQL): Looks for GraphQL endpoints at common paths and crawled URLs, checks whether they answer introspection queries, suggest field names, serve an IDE, batch operations, or run mutations sent as a form or over GET (CSRF), and makes the arguments of the schema's queries injection points. It runs at the safe level.

## References

- [OWASP GraphQL Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/GraphQL_Cheat_Sheet.html)
- [CWE-200](https://cwe.mitre.org/data/definitions/200.html)

## Related findings

- [GraphQL Query Batching Allowed](/rules/http.graphql.batching/) (`http.graphql.batching`)
- [GraphQL Mutations Accepted Cross-Site (CSRF)](/rules/http.graphql.csrf/) (`http.graphql.csrf`)
- [GraphQL IDE Exposed](/rules/http.graphql.ide/) (`http.graphql.ide`)
- [GraphQL Without a Query Depth Limit](/rules/http.graphql.no-depth-limit/) (`http.graphql.no-depth-limit`)
- [GraphQL Field Suggestions with Introspection Disabled](/rules/http.graphql.suggestions/) (`http.graphql.suggestions`)

[All rules](/rules/) · [Suppressing a finding](/ci/#accepting-findings-ignore-rules)
{% endraw %}
