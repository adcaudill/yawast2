---
layout: doc
title: "Path Traversal When Writing a File"
permalink: /rules/inject.path-traversal.write/
section: reference
rule: inject.path-traversal.write
description: "A parameter names a file the application creates, and accepts paths outside the intended directory: yawast had it create empty files with random names in /tmp, which the evidence lists."
---
<!-- Generated from the rule catalog by scripts/update-site-data.sh; edit internal/rules/catalog instead. -->
{% raw %}
<p class="rule-meta"><code>inject.path-traversal.write</code> <span class="badge sev-high">high</span> <a class="badge" href="https://cwe.mitre.org/data/definitions/22.html">CWE-22</a> <a class="badge" href="https://cwe.mitre.org/data/definitions/73.html">CWE-73</a></p>

## What it means

A parameter names a file the application creates, and accepts paths outside the intended directory: yawast had it create empty files with random names in /tmp, which the evidence lists. An attacker can create or overwrite any file the application may write: its own code or configuration, a scheduled task, or a key that lets them in, which often leads to remote code execution, or damage a file the system needs.

## How to fix it

Do not build file paths from request parameters. Name files yourself (a random name, with the user's name for it kept in the database), or resolve the path and check that it stays inside the intended directory before opening it. Run the application as a user that can write only where it must.

## How yawast finds it

The [`inject.path-traversal`](/checks/#inject.path-traversal) check (Path traversal): Injects relative and absolute paths to /proc/version, /etc/passwd, and win.ini (with filter bypasses), php://filter, and on Java sites /WEB-INF/web.xml, and reports parameters whose responses contain the file, or tell whether a file outside the application's directory exists. It runs at the safe level.

## References

- [OWASP - Path Traversal](https://owasp.org/www-community/attacks/Path_Traversal)
- [CWE-73 - External Control of File Name or Path](https://cwe.mitre.org/data/definitions/73.html)
- [CWE-22](https://cwe.mitre.org/data/definitions/22.html)
- [CWE-73](https://cwe.mitre.org/data/definitions/73.html)

## Related findings

- [Path Traversal](/rules/inject.path-traversal/) (`inject.path-traversal`)
- [Path Traversal Showing Which Files Exist](/rules/inject.path-traversal.exists/) (`inject.path-traversal.exists`)

[All rules](/rules/) · [Suppressing a finding](/ci/#accepting-findings-ignore-rules)
{% endraw %}
