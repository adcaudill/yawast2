---
layout: doc
title: "Path Traversal"
permalink: /rules/inject.path-traversal/
section: reference
rule: inject.path-traversal
description: "A parameter names a file the server reads, and accepts paths outside the intended directory: the response to a path to a system file (/proc/version, /etc/passwd, or win.ini, the site's own PHP source through php://filter, or a Java application's /WEB-INF/web.xml, which the server never serves itself) contains that file."
---
<!-- Generated from the rule catalog by scripts/update-site-data.sh; edit internal/rules/catalog instead. -->
{% raw %}
<p class="rule-meta"><code>inject.path-traversal</code> <span class="badge sev-high">high</span> <a class="badge" href="https://cwe.mitre.org/data/definitions/22.html">CWE-22</a> <a class="badge" href="https://cwe.mitre.org/data/definitions/98.html">CWE-98</a></p>

## What it means

A parameter names a file the server reads, and accepts paths outside the intended directory: the response to a path to a system file (/proc/version, /etc/passwd, or win.ini, the site's own PHP source through php://filter, or a Java application's /WEB-INF/web.xml, which the server never serves itself) contains that file. An attacker can read any file the application can, such as source code, configuration with credentials, and keys; where the file is included as code (PHP include), it can lead to remote code execution. The evidence names the technique (for example, a filter bypass).

## Impact

An attacker reads any file the application can: source code, configuration with database passwords and API keys, private keys, and other users' files. Where the file is included as code (PHP `include`), it can lead to remote code execution.

## How it works

The application builds a file path from the parameter, and `../` sequences
(or an absolute path) in it reach files outside the intended directory.
yawast confirms it by reading a file every system has (`/etc/passwd`,
`win.ini`) and finding its content in the response; the finding's `technique`
names how, including filter bypasses such as `....//` or encoded slashes. On
Java sites it also reads the application's `/WEB-INF/web.xml`: a servlet's
own file lookups (`getResourceAsStream`, `getRealPath`) can't leave the
application, but reach `WEB-INF`, with its configuration, classes, and
libraries (techniques `java-root` and `java-relative-1` to `-4`, the
directories climbed).

## How to fix it

Do not build paths from input. Map what the user may choose to files you
control: an ID or a name looked up in a table or an allowlist. When a path is
unavoidable, resolve it and check that the result is inside the base
directory:

```python
base = Path("/srv/downloads").resolve()
target = (base / name).resolve()
if not target.is_relative_to(base):
    abort(404)
```

```go
// Go 1.24+: os.Root confines every open to the directory.
root, _ := os.OpenRoot("/srv/downloads")
f, err := root.Open(name)
```

Never pass input to `include`, `require`, or template loaders.

## How yawast finds it

The [`inject.path-traversal`](/checks/#inject.path-traversal) check (Path traversal): Injects relative and absolute paths to /proc/version, /etc/passwd, and win.ini (with filter bypasses), php://filter, and on Java sites /WEB-INF/web.xml, and reports parameters whose responses contain the file, or tell whether a file outside the application's directory exists. It runs at the safe level.

## References

- [OWASP - Path Traversal](https://owasp.org/www-community/attacks/Path_Traversal)
- [CWE-22](https://cwe.mitre.org/data/definitions/22.html)
- [CWE-98](https://cwe.mitre.org/data/definitions/98.html)

## Related findings

- [Path Traversal Showing Which Files Exist](/rules/inject.path-traversal.exists/) (`inject.path-traversal.exists`)
- [Path Traversal When Writing a File](/rules/inject.path-traversal.write/) (`inject.path-traversal.write`)

[All rules](/rules/) · [Suppressing a finding](/ci/#accepting-findings-ignore-rules)
{% endraw %}
