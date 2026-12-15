---
layout: doc
title: "GraphQL Without a Query Depth Limit"
permalink: /rules/http.graphql.no-depth-limit/
section: reference
rule: http.graphql.no-depth-limit
description: "The GraphQL endpoint answered a query nested 13 levels deep."
---
<!-- Generated from the rule catalog by scripts/update-site-data.sh; edit internal/rules/catalog instead. -->
{% raw %}
<p class="rule-meta"><code>http.graphql.no-depth-limit</code> <span class="badge sev-low">low</span> <a class="badge" href="https://cwe.mitre.org/data/definitions/400.html">CWE-400</a> <a class="badge" href="https://cwe.mitre.org/data/definitions/770.html">CWE-770</a></p>

## What it means

The GraphQL endpoint answered a query nested 13 levels deep. Without a depth limit (or query cost analysis), a query that nests a recursive relation (a user's friends' friends' friends, or a type's fields' types) makes the server do work that grows exponentially with the depth: a denial of service in one request. OWASP ASVS asks for depth or cost limiting, or a query allow-list (V4.3.1).

## How to fix it

Limit query depth (graphql-depth-limit, or your server's setting) to what your clients need, add query cost analysis and a timeout, or accept only persisted (allow-listed) queries in production.

## How yawast finds it

The [`http.graphql`](/checks/#http.graphql) check (GraphQL): Looks for GraphQL endpoints at common paths and crawled URLs, checks whether they answer introspection queries, suggest field names, serve an IDE, batch operations, or run mutations sent as a form or over GET (CSRF), and makes the arguments of the schema's queries injection points. It runs at the safe level.

## References

- [OWASP GraphQL Cheat Sheet - Query Limiting](https://cheatsheetseries.owasp.org/cheatsheets/GraphQL_Cheat_Sheet.html#query-limiting-depth-amount)
- [CWE-400](https://cwe.mitre.org/data/definitions/400.html)
- [CWE-770](https://cwe.mitre.org/data/definitions/770.html)

## Related findings

- [GraphQL Query Batching Allowed](/rules/http.graphql.batching/) (`http.graphql.batching`)
- [GraphQL Mutations Accepted Cross-Site (CSRF)](/rules/http.graphql.csrf/) (`http.graphql.csrf`)
- [GraphQL IDE Exposed](/rules/http.graphql.ide/) (`http.graphql.ide`)
- [GraphQL Introspection Enabled](/rules/http.graphql.introspection/) (`http.graphql.introspection`)
- [GraphQL Field Suggestions with Introspection Disabled](/rules/http.graphql.suggestions/) (`http.graphql.suggestions`)

[All rules](/rules/) · [Suppressing a finding](/ci/#accepting-findings-ignore-rules)
{% endraw %}
