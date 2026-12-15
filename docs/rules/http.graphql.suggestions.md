---
layout: doc
title: "GraphQL Field Suggestions with Introspection Disabled"
permalink: /rules/http.graphql.suggestions/
section: reference
rule: http.graphql.suggestions
description: "Introspection is off, but the endpoint's errors for misspelled fields suggest the real ones (\"Did you mean \"user\"?\")."
---
<!-- Generated from the rule catalog by scripts/update-site-data.sh; edit internal/rules/catalog instead. -->
{% raw %}
<p class="rule-meta"><code>http.graphql.suggestions</code> <span class="badge sev-low">low</span> <a class="badge" href="https://cwe.mitre.org/data/definitions/200.html">CWE-200</a></p>

## What it means

Introspection is off, but the endpoint's errors for misspelled fields suggest the real ones ("Did you mean "user"?"). Tools such as Clairvoyance rebuild most of the schema this way, a guess at a time, which undoes disabling introspection. The evidence lists the names the errors gave for yawast's guesses.

## How to fix it

Turn suggestions off along with introspection: in Apollo Server, hideSchemaDetailsFromClientErrors: true; in GraphQL Yoga and Envelop, the blockFieldSuggestions plugin (GraphQL Armor); elsewhere, a validation rule or error formatter that removes "Did you mean" from messages.

## How yawast finds it

The [`http.graphql`](/checks/#http.graphql) check (GraphQL): Looks for GraphQL endpoints at common paths and crawled URLs, checks whether they answer introspection queries, suggest field names, serve an IDE, batch operations, or run mutations sent as a form or over GET (CSRF), and makes the arguments of the schema's queries injection points. It runs at the safe level.

## References

- [OWASP GraphQL Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/GraphQL_Cheat_Sheet.html)
- [CWE-200](https://cwe.mitre.org/data/definitions/200.html)

## Related findings

- [GraphQL Query Batching Allowed](/rules/http.graphql.batching/) (`http.graphql.batching`)
- [GraphQL Mutations Accepted Cross-Site (CSRF)](/rules/http.graphql.csrf/) (`http.graphql.csrf`)
- [GraphQL IDE Exposed](/rules/http.graphql.ide/) (`http.graphql.ide`)
- [GraphQL Introspection Enabled](/rules/http.graphql.introspection/) (`http.graphql.introspection`)
- [GraphQL Without a Query Depth Limit](/rules/http.graphql.no-depth-limit/) (`http.graphql.no-depth-limit`)

[All rules](/rules/) · [Suppressing a finding](/ci/#accepting-findings-ignore-rules)
{% endraw %}
