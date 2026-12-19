---
layout: doc
title: "OS Command Injection"
permalink: /rules/inject.cmdi/
section: reference
rule: inject.cmdi
description: "User input is passed to an operating system shell, allowing an attacker to run arbitrary commands with the privileges of the application."
---
<!-- Generated from the rule catalog by scripts/update-site-data.sh; edit internal/rules/catalog instead. -->
{% raw %}
<p class="rule-meta"><code>inject.cmdi</code> <span class="badge sev-critical">critical</span> <a class="badge" href="https://cwe.mitre.org/data/definitions/78.html">CWE-78</a></p>

## What it means

User input is passed to an operating system shell, allowing an attacker to run arbitrary commands with the privileges of the application. Confirmed either by command output appearing in the response (output-based) or by response delays that follow an injected sleep (time-based). Evidence with sent_as means the parameter went as an array (name[]): a sanitizer written for strings passed its element whole.

## Impact

An attacker runs operating-system commands on the server with the application's privileges: reading files and secrets, installing malware or cryptominers, and moving on to other systems the server can reach. This is usually a complete compromise of the server.

## How it works

The application passes the parameter to a shell (`sh -c`, `cmd.exe /c`,
`system()`, backticks, `exec` with a command string), and shell syntax in the
value (`;`, `|`, `&&`, `$(...)`, backticks) runs commands of the attacker's
choice. yawast confirms it by having the shell join a split marker, which
plain reflection cannot produce, or, for blind injection, with a delay.

## How to fix it

Avoid the shell: call the program directly with an argument list, so the
value is one argument whatever it contains.

```python
subprocess.run(["ping", "-c", "1", host], check=True)   # not shell=True
```

```javascript
execFile("ping", ["-c", "1", host]);                     // not exec(`ping ${host}`)
```

Validate the value against what it should be (a host name, an IP address)
before using it, and add `--` before user-supplied arguments so they cannot be
read as options. Better still, use a library for the task (DNS lookups, image
conversion) instead of a command.

## How yawast finds it

The [`inject.cmdi`](/checks/#inject.cmdi) check (OS command injection): Injects shell command separators and substitutions with an echo marker that only appears if executed, and, at the intrusive level, time delays for blind injection. It runs at the safe level.

## References

- [OWASP - OS Command Injection Defense Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/OS_Command_Injection_Defense_Cheat_Sheet.html)
- [CWE-78](https://cwe.mitre.org/data/definitions/78.html)

## Related findings

- [Input in a Shell Command the Server Can't Run](/rules/inject.cmdi.no-shell/) (`inject.cmdi.no-shell`)

[All rules](/rules/) · [Suppressing a finding](/ci/#accepting-findings-ignore-rules)
{% endraw %}
