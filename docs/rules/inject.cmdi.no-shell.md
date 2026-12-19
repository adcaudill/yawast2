---
layout: doc
title: "Input in a Shell Command the Server Can't Run"
permalink: /rules/inject.cmdi.no-shell/
section: reference
rule: inject.cmdi.no-shell
description: "The page runs a shell command (built from its input, when the error shows the input in the command line), and the server can't start the shell: its image has none (Chainguard's, distroless, scratch)."
---
<!-- Generated from the rule catalog by scripts/update-site-data.sh; edit internal/rules/catalog instead. -->
{% raw %}
<p class="rule-meta"><code>inject.cmdi.no-shell</code> <span class="badge sev-medium">medium</span> <a class="badge" href="https://cwe.mitre.org/data/definitions/78.html">CWE-78</a> <a class="badge" href="https://cwe.mitre.org/data/definitions/209.html">CWE-209</a></p>

## What it means

The page runs a shell command (built from its input, when the error shows the input in the command line), and the server can't start the shell: its image has none (Chainguard's, distroless, scratch). Nothing runs now, so this isn't command injection yet; it's the code flaw behind it, and on an image with a shell (a base image changed, a debug image) the same code runs what an attacker sends. The error also shows the server's command lines to anyone.

## How to fix it

Don't build shell commands from input: call programs directly with an argument list (execFile, subprocess with a list), or use a library instead of a program. Don't show error details (the command line) in responses.

## How yawast finds it

The [`inject.cmdi`](/checks/#inject.cmdi) check (OS command injection): Injects shell command separators and substitutions with an echo marker that only appears if executed, and, at the intrusive level, time delays for blind injection. It runs at the safe level.

## References

- [OWASP - OS Command Injection Defense Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/OS_Command_Injection_Defense_Cheat_Sheet.html)
- [CWE-78](https://cwe.mitre.org/data/definitions/78.html)
- [CWE-209](https://cwe.mitre.org/data/definitions/209.html)

## Related findings

- [OS Command Injection](/rules/inject.cmdi/) (`inject.cmdi`)

[All rules](/rules/) · [Suppressing a finding](/ci/#accepting-findings-ignore-rules)
{% endraw %}
