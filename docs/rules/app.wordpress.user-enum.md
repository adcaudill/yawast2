---
layout: doc
title: "WordPress Users Listed by the REST API"
permalink: /rules/app.wordpress.user-enum/
section: reference
rule: app.wordpress.user-enum
description: "WordPress lists user accounts and their login slugs to unauthenticated visitors, giving attackers valid usernames for password guessing: the REST API's users endpoint (/wp-json/wp/v2/users, or ?rest_route=/wp/v2/users), or author archives by number (?author=1 redirects to /author/\u003cslug\u003e/)."
---
<!-- Generated from the rule catalog by scripts/update-site-data.sh; edit internal/rules/catalog instead. -->
{% raw %}
<p class="rule-meta"><code>app.wordpress.user-enum</code> <span class="badge sev-medium">medium</span> <a class="badge" href="https://cwe.mitre.org/data/definitions/200.html">CWE-200</a></p>

## What it means

WordPress lists user accounts and their login slugs to unauthenticated visitors, giving attackers valid usernames for password guessing: the REST API's users endpoint (/wp-json/wp/v2/users, or ?rest_route=/wp/v2/users), or author archives by number (?author=1 redirects to /author/&lt;slug&gt;/). The evidence's technique says which.

## How to fix it

Restrict the users endpoint to authenticated requests (a security plugin, or a rest_endpoints filter), and redirect ?author= requests from visitors before WordPress's canonical redirect (template_redirect at a priority below 10). Each one closed leaves the other open.

## How yawast finds it

The [`apps.wordpress`](/checks/#apps.wordpress) check (WordPress): On WordPress sites, checks whether the REST API or author archives list users and whether plugin files disclose the install path. It runs at the safe level.

## References

- [CWE-200](https://cwe.mitre.org/data/definitions/200.html)

## Related findings

- [WordPress Plugin Path Disclosure](/rules/app.wordpress.path-disclosure/) (`app.wordpress.path-disclosure`)

[All rules](/rules/) · [Suppressing a finding](/ci/#accepting-findings-ignore-rules)
{% endraw %}
