---
layout: doc
title: "Path Traversal Through a Static File Handler"
permalink: /rules/http.static-traversal/
section: reference
rule: http.static-traversal
description: "The server serves files outside the directory a URL maps to: yawast climbed out of it with ../ (as written, encoded, or encoded twice, as a handler decodes after checking the path) and was sent /etc/passwd or win.ini (or, on Java, WEB-INF/web.xml through a dot segment the container's protection misses; or, where the file was refused, a listing of /etc)."
---
<!-- Generated from the rule catalog by scripts/update-site-data.sh; edit internal/rules/catalog instead. -->
{% raw %}
<p class="rule-meta"><code>http.static-traversal</code> <span class="badge sev-high">high</span> <a class="badge" href="https://cwe.mitre.org/data/definitions/22.html">CWE-22</a> <a class="badge" href="https://cwe.mitre.org/data/definitions/23.html">CWE-23</a></p>

## What it means

The server serves files outside the directory a URL maps to: yawast climbed out of it with ../ (as written, encoded, or encoded twice, as a handler decodes after checking the path) and was sent /etc/passwd or win.ini (or, on Java, WEB-INF/web.xml through a dot segment the container's protection misses; or, where the file was refused, a listing of /etc). Anyone reads any file the server process can: the application's source and configuration, its keys and database passwords. Many servers' CVEs are this: Apache httpd 2.4.49 and 2.4.50, aiohttp's follow_symlinks, uWSGI's static map, Jetty's WEB-INF through %2e and %u002e, Spring on Jetty through UTF-8 characters its decoder truncates to .%u002e, and products' own directories (Grafana's plugins, Flink's logs, Elasticsearch's site plugins), which yawast climbs out of where it recognizes the product.

## How to fix it

Update the server or framework serving the files; keep static directories mapped to a directory holding only public files, and run the server as a user that can't read the rest.

## How yawast finds it

The [`http.static-traversal`](/checks/#http.static-traversal) check (Static file path traversal): Requests /etc/passwd and win.ini through each directory the site serves files from (and the usual static ones), climbing out with ../ as written, encoded and double-encoded: the file served is the finding. It runs at the safe level.

## References

- [CWE-22](https://cwe.mitre.org/data/definitions/22.html)
- [CWE-23](https://cwe.mitre.org/data/definitions/23.html)

[All rules](/rules/) · [Suppressing a finding](/ci/#accepting-findings-ignore-rules)
{% endraw %}
