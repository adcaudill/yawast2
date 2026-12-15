---
layout: doc
title: "GraphQL IDE Exposed"
permalink: /rules/http.graphql.ide/
section: reference
rule: http.graphql.ide
description: "The site serves a GraphQL IDE (GraphiQL, GraphQL Playground, Apollo Sandbox, Altair, or Voyager), a development tool that lets anyone write and run queries against the API from the browser, with the schema as documentation where introspection is on."
---
<!-- Generated from the rule catalog by scripts/update-site-data.sh; edit internal/rules/catalog instead. -->
{% raw %}
<p class="rule-meta"><code>http.graphql.ide</code> <span class="badge sev-info">info</span> <a class="badge" href="https://cwe.mitre.org/data/definitions/200.html">CWE-200</a></p>

## What it means

The site serves a GraphQL IDE (GraphiQL, GraphQL Playground, Apollo Sandbox, Altair, or Voyager), a development tool that lets anyone write and run queries against the API from the browser, with the schema as documentation where introspection is on. It usually means a development configuration in production.

## How to fix it

Serve the IDE only in development: graphiql: false in express-graphql, graphene-django, Strawberry, and GraphQL Yoga, and the production landing page in Apollo Server (NODE_ENV=production, or ApolloServerPluginLandingPageDisabled).

## How yawast finds it

The [`http.graphql`](/checks/#http.graphql) check (GraphQL): Looks for GraphQL endpoints at common paths and crawled URLs, checks whether they answer introspection queries, suggest field names, serve an IDE, batch operations, or run mutations sent as a form or over GET (CSRF), and makes the arguments of the schema's queries injection points. It runs at the safe level.

## References

- [CWE-200](https://cwe.mitre.org/data/definitions/200.html)

## Related findings

- [GraphQL Query Batching Allowed](/rules/http.graphql.batching/) (`http.graphql.batching`)
- [GraphQL Mutations Accepted Cross-Site (CSRF)](/rules/http.graphql.csrf/) (`http.graphql.csrf`)
- [GraphQL Introspection Enabled](/rules/http.graphql.introspection/) (`http.graphql.introspection`)
- [GraphQL Without a Query Depth Limit](/rules/http.graphql.no-depth-limit/) (`http.graphql.no-depth-limit`)
- [GraphQL Field Suggestions with Introspection Disabled](/rules/http.graphql.suggestions/) (`http.graphql.suggestions`)

[All rules](/rules/) · [Suppressing a finding](/ci/#accepting-findings-ignore-rules)
{% endraw %}
