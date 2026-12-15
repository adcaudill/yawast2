---
layout: doc
title: "Input Type Not Checked"
permalink: /rules/inject.type-confusion/
section: reference
rule: inject.type-confusion
description: "A parameter sent as an array (name[]=value) where the application expects a string reaches code that fails on it: the response shows the runtime's type error (PHP, Node.js, Python, or Ruby)."
---
<!-- Generated from the rule catalog by scripts/update-site-data.sh; edit internal/rules/catalog instead. -->
{% raw %}
<p class="rule-meta"><code>inject.type-confusion</code> <span class="badge sev-low">low</span> <a class="badge" href="https://cwe.mitre.org/data/definitions/843.html">CWE-843</a> <a class="badge" href="https://cwe.mitre.org/data/definitions/20.html">CWE-20</a></p>

## What it means

A parameter sent as an array (name[]=value) where the application expects a string reaches code that fails on it: the response shows the runtime's type error (PHP, Node.js, Python, or Ruby). The application uses input without checking its type, so an array or object can reach comparisons and lookups that mean something else for it: a loose comparison that an array always passes, a token check skipped, or a NoSQL query operator. The error message itself also discloses code paths. OWASP ASVS asks for strict type checks (V15.3.5).

## How to fix it

Check each input's type before using it (validation schemas, typed request binding), and reject arrays and objects where a string is expected; compare with strict equality.

## How yawast finds it

The [`inject.type`](/checks/#inject.type) check (Type confusion): Sends each query and form parameter as an array (name[]=value), and each JSON field as an array ([value]), and reports those where the response shows the runtime failing on it (PHP, Node.js, Python, Ruby type errors). It runs at the safe level.

## References

- [OWASP ASVS 5.0 - V15.3.5](https://github.com/OWASP/ASVS/blob/v5.0.0/5.0/en/0x24-V15-Secure-Coding-and-Architecture.md)
- [CWE-843](https://cwe.mitre.org/data/definitions/843.html)
- [CWE-20](https://cwe.mitre.org/data/definitions/20.html)

[All rules](/rules/) · [Suppressing a finding](/ci/#accepting-findings-ignore-rules)
{% endraw %}
