---
layout: doc
title: "WordPress Plugin Path Disclosure"
permalink: /rules/app.wordpress.path-disclosure/
section: reference
rule: app.wordpress.path-disclosure
description: "Requesting a plugin file directly produces a PHP fatal error that shows the server's file system path."
---
<!-- Generated from the rule catalog by scripts/update-site-data.sh; edit internal/rules/catalog instead. -->
{% raw %}
<p class="rule-meta"><code>app.wordpress.path-disclosure</code> <span class="badge sev-low">low</span> <a class="badge" href="https://cwe.mitre.org/data/definitions/209.html">CWE-209</a></p>

## What it means

Requesting a plugin file directly produces a PHP fatal error that shows the server's file system path.

## How to fix it

Set display_errors=Off in production and block direct access to plugin files.

## How yawast finds it

The [`apps.wordpress`](/checks/#apps.wordpress) check (WordPress): On WordPress sites, checks whether the REST API or author archives list users and whether plugin files disclose the install path. It runs at the safe level.

## References

- [CWE-209](https://cwe.mitre.org/data/definitions/209.html)

## Related findings

- [WordPress Users Listed by the REST API](/rules/app.wordpress.user-enum/) (`app.wordpress.user-enum`)

[All rules](/rules/) · [Suppressing a finding](/ci/#accepting-findings-ignore-rules)
{% endraw %}
