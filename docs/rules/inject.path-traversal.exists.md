---
layout: doc
title: "Path Traversal Showing Which Files Exist"
permalink: /rules/inject.path-traversal.exists/
section: reference
rule: inject.path-traversal.exists
description: "A parameter becomes part of a file's path, and accepts paths outside the intended directory: the answers tell a system file that exists from one that doesn't, though they don't show its content."
---
<!-- Generated from the rule catalog by scripts/update-site-data.sh; edit internal/rules/catalog instead. -->
{% raw %}
<p class="rule-meta"><code>inject.path-traversal.exists</code> <span class="badge sev-medium">medium</span> <a class="badge" href="https://cwe.mitre.org/data/definitions/22.html">CWE-22</a> <a class="badge" href="https://cwe.mitre.org/data/definitions/203.html">CWE-203</a></p>

## What it means

A parameter becomes part of a file's path, and accepts paths outside the intended directory: the answers tell a system file that exists from one that doesn't, though they don't show its content. An attacker can map the server's files (installed software, configuration, user names from their home directories), and whatever the application does with the file next (reads, includes, deletes, or overwrites it) happens to a file of the attacker's choice.

## How to fix it

Do not build file paths from request parameters. Map allowed names to files (an allowlist or IDs), or, if paths are unavoidable, resolve them and check that the result stays inside the intended directory before touching the file system.

## How yawast finds it

The [`inject.path-traversal`](/checks/#inject.path-traversal) check (Path traversal): Injects relative and absolute paths to /proc/version, /etc/passwd, and win.ini (with filter bypasses), php://filter, and on Java sites /WEB-INF/web.xml, and reports parameters whose responses contain the file, or tell whether a file outside the application's directory exists. It runs at the safe level.

## References

- [OWASP - Path Traversal](https://owasp.org/www-community/attacks/Path_Traversal)
- [CWE-22](https://cwe.mitre.org/data/definitions/22.html)
- [CWE-203](https://cwe.mitre.org/data/definitions/203.html)

## Related findings

- [Path Traversal](/rules/inject.path-traversal/) (`inject.path-traversal`)
- [Path Traversal When Writing a File](/rules/inject.path-traversal.write/) (`inject.path-traversal.write`)

[All rules](/rules/) · [Suppressing a finding](/ci/#accepting-findings-ignore-rules)
{% endraw %}
