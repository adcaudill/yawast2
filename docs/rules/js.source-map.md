---
layout: doc
title: "JavaScript Source Maps Published"
permalink: /rules/js.source-map/
section: reference
rule: js.source-map
description: "Source maps for the site's scripts are publicly accessible."
---
<!-- Generated from the rule catalog by scripts/update-site-data.sh; edit internal/rules/catalog instead. -->
{% raw %}
<p class="rule-meta"><code>js.source-map</code> <span class="badge sev-low">low</span> <a class="badge" href="https://cwe.mitre.org/data/definitions/540.html">CWE-540</a></p>

## What it means

Source maps for the site's scripts are publicly accessible. They give the original file names and project layout and, usually, the original source code with its comments, which make it far easier to find flaws in client-side logic, hidden API routes, and leftover secrets (the secret search reads them too). The evidence counts the maps, their sources, and how many include the source itself.

## How to fix it

Do not deploy source maps to production, or serve them only to your error-reporting service (for example, upload them to it and delete them from the web server).

## How yawast finds it

The [`js.source-maps`](/checks/#js.source-maps) check (Source maps): Requests the source maps of the site's scripts (named by the script, or at the script's URL plus .map) and reports those that are published. It runs at the safe level.

## References

- [CWE-540](https://cwe.mitre.org/data/definitions/540.html)

[All rules](/rules/) · [Suppressing a finding](/ci/#accepting-findings-ignore-rules)
{% endraw %}
