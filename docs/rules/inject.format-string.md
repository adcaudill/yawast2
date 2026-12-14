---
layout: doc
title: "Format String Injection"
permalink: /rules/inject.format-string/
section: reference
rule: inject.format-string
description: "A parameter is used as a format string: a printf directive (%08x) or a Python str.format field ({0.__class__.__name__}) sent in it came back replaced by its output, or caused the runtime's error about missing format arguments."
---
<!-- Generated from the rule catalog by scripts/update-site-data.sh; edit internal/rules/catalog instead. -->
{% raw %}
<p class="rule-meta"><code>inject.format-string</code> <span class="badge sev-medium">medium</span> <a class="badge" href="https://cwe.mitre.org/data/definitions/134.html">CWE-134</a></p>

## What it means

A parameter is used as a format string: a printf directive (%08x) or a Python str.format field ({0.__class__.__name__}) sent in it came back replaced by its output, or caused the runtime's error about missing format arguments. In C, printf-style formats read the stack (and %n writes memory, which yawast never sends); in Python, str.format fields reach the object's attributes, and through them the application's globals and secrets (a {0.__init__.__globals__} field); elsewhere, errors and disclosure. OWASP ASVS asks for format strings to be sanitized (V1.3.10).

## How to fix it

Never use input as a format string: pass it as an argument (printf("%s", input), "{}".format(input), String.format("%s", input)), or use a template engine that escapes.

## How yawast finds it

The [`inject.format`](/checks/#inject.format) check (Format string injection): For parameters the page shows, sends a printf directive (%08x) and a Python str.format field between markers, and reports those whose output replaces them, or that cause format errors. It runs at the safe level.

## References

- [OWASP - Format string attack](https://owasp.org/www-community/attacks/Format_string_attack)
- [OWASP ASVS 5.0 - V1.3.10](https://github.com/OWASP/ASVS/blob/v5.0.0/5.0/en/0x10-V1-Encoding-and-Sanitization.md)
- [CWE-134](https://cwe.mitre.org/data/definitions/134.html)

[All rules](/rules/) · [Suppressing a finding](/ci/#accepting-findings-ignore-rules)
{% endraw %}
