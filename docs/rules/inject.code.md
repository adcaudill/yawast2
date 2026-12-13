---
layout: doc
title: "Server-Side Code Injection"
permalink: /rules/inject.code/
section: reference
rule: inject.code
description: "A request parameter is evaluated as code by the application's own language: PHP's eval or assert, JavaScript's eval, Function, or vm on Node.js, Python's eval or exec, Ruby's eval or instance_eval, or Perl's eval."
---
<!-- Generated from the rule catalog by scripts/update-site-data.sh; edit internal/rules/catalog instead. -->
{% raw %}
<p class="rule-meta"><code>inject.code</code> <span class="badge sev-critical">critical</span> <a class="badge" href="https://cwe.mitre.org/data/definitions/94.html">CWE-94</a> <a class="badge" href="https://cwe.mitre.org/data/definitions/95.html">CWE-95</a></p>

## What it means

A request parameter is evaluated as code by the application's own language: PHP's eval or assert, JavaScript's eval, Function, or vm on Node.js, Python's eval or exec, Ruby's eval or instance_eval, or Perl's eval. An attacker runs any code the application can, which usually means commands on the server, reading its files and secrets, and reaching its databases. The evidence records the language, where the input lands (the whole expression, or inside a string literal), and how it was confirmed: an expression only that language computes (reversing a random string) evaluated in the response, the language's parse error for evaluated code, or a sleep.

## How to fix it

Don't evaluate input as code. Parse the values the feature needs (a number, a name from a fixed set) and act on them; a calculator should use a math expression parser, not eval. Where code must be dynamic, choose it from a fixed set by the input rather than building it from the input.

## How yawast finds it

The [`inject.code`](/checks/#inject.code) check (Server-side code injection): Sends, for PHP, Node.js, Python, Ruby, and Perl, an expression that only that language computes (reversing a random string), as the whole value and inside string literals; then their eval parse errors, (intrusive) a sleep, and with --oob a lookup of an out-of-band host, for code evaluated where nothing shows. It runs at the safe level.

## References

- [OWASP - Code Injection](https://owasp.org/www-community/attacks/Code_Injection)
- [CWE-94](https://cwe.mitre.org/data/definitions/94.html)
- [CWE-95](https://cwe.mitre.org/data/definitions/95.html)

[All rules](/rules/) · [Suppressing a finding](/ci/#accepting-findings-ignore-rules)
{% endraw %}
