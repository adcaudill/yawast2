---
layout: doc
title: "GraphQL Mutations Accepted Cross-Site (CSRF)"
permalink: /rules/http.graphql.csrf/
section: reference
rule: http.graphql.csrf
description: "The endpoint runs a mutation sent as a request a browser makes cross-site without asking first: a form post (application/x-www-form-urlencoded), multipart/form-data, text/plain, or GET."
---
<!-- Generated from the rule catalog by scripts/update-site-data.sh; edit internal/rules/catalog instead. -->
{% raw %}
<p class="rule-meta"><code>http.graphql.csrf</code> <span class="badge sev-medium">medium</span> <a class="badge" href="https://cwe.mitre.org/data/definitions/352.html">CWE-352</a></p>

## What it means

The endpoint runs a mutation sent as a request a browser makes cross-site without asking first: a form post (application/x-www-form-urlencoded), multipart/form-data, text/plain, or GET. Any website a signed-in user visits can then run mutations as that user, if the API reads a cookie (or other credential the browser sends by itself). yawast sends mutation { __typename }, which names the mutation type and runs nothing.

## How to fix it

Accept operations only as application/json POSTs (or require a custom header such as Apollo's apollo-require-preflight), and never run mutations from GET. Apollo Server does this by default (csrfPrevention); in GraphQL Yoga add the useCSRFPrevention plugin; don't wrap graphene-django's view in csrf_exempt while it reads the session cookie; replace express-graphql, which is no longer maintained.

## How yawast finds it

The [`http.graphql`](/checks/#http.graphql) check (GraphQL): Looks for GraphQL endpoints at common paths and crawled URLs, checks whether they answer introspection queries, suggest field names, serve an IDE, batch operations, or run mutations sent as a form or over GET (CSRF), and makes the arguments of the schema's queries injection points. It runs at the safe level.

## References

- [Apollo Server - Preventing Cross-Site Request Forgery (CSRF)](https://www.apollographql.com/docs/apollo-server/security/cors#preventing-cross-site-request-forgery-csrf)
- [CWE-352](https://cwe.mitre.org/data/definitions/352.html)

## Related findings

- [GraphQL Query Batching Allowed](/rules/http.graphql.batching/) (`http.graphql.batching`)
- [GraphQL IDE Exposed](/rules/http.graphql.ide/) (`http.graphql.ide`)
- [GraphQL Introspection Enabled](/rules/http.graphql.introspection/) (`http.graphql.introspection`)
- [GraphQL Without a Query Depth Limit](/rules/http.graphql.no-depth-limit/) (`http.graphql.no-depth-limit`)
- [GraphQL Field Suggestions with Introspection Disabled](/rules/http.graphql.suggestions/) (`http.graphql.suggestions`)

[All rules](/rules/) · [Suppressing a finding](/ci/#accepting-findings-ignore-rules)
{% endraw %}
