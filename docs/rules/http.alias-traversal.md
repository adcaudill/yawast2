---
layout: doc
title: "Path Traversal Through an Alias (nginx Off-by-Slash)"
permalink: /rules/http.alias-traversal/
section: reference
rule: http.alias-traversal
description: "A location without a trailing slash maps to an alias with one (location /static { alias /app/static/; } in nginx), so a request for /static../ resolves to the directory above the alias."
---
<!-- Generated from the rule catalog by scripts/update-site-data.sh; edit internal/rules/catalog instead. -->
{% raw %}
<p class="rule-meta"><code>http.alias-traversal</code> <span class="badge sev-high">high</span> <a class="badge" href="https://cwe.mitre.org/data/definitions/22.html">CWE-22</a> <a class="badge" href="https://cwe.mitre.org/data/definitions/23.html">CWE-23</a></p>

## What it means

A location without a trailing slash maps to an alias with one (location /static { alias /app/static/; } in nginx), so a request for /static../ resolves to the directory above the alias. Anyone can read files there: often the application's source code, its configuration (.env, settings files with database passwords and keys), and its version-control data. yawast requested one of the site's own files through the prefix with "../" and its name added back, and got the file; a random directory in its place wasn't served.

## How to fix it

End the location and the alias the same way: location /static/ { alias /app/static/; }. Better, use root where the path allows it (location /static/ { root /app; }), and keep the application's source outside any directory the server serves.

## How yawast finds it

The [`http.alias-traversal`](/checks/#http.alias-traversal) check (Alias traversal (nginx off-by-slash)): Requests the site's own files through each directory prefix with "." and "../" (/static./app.css, /static../static/app.css) and reports prefixes that serve them, which reach the directory above an alias. It runs at the safe level.

## References

- [Gixy - path traversal via misconfigured alias](https://github.com/yandex/gixy/blob/master/docs/en/plugins/aliastraversal.md)
- [CWE-22](https://cwe.mitre.org/data/definitions/22.html)
- [CWE-23](https://cwe.mitre.org/data/definitions/23.html)

[All rules](/rules/) · [Suppressing a finding](/ci/#accepting-findings-ignore-rules)
{% endraw %}
