---
layout: doc
title: "JSON Injection"
permalink: /rules/inject.json/
section: reference
rule: inject.json
description: "A JSON response repeats a parameter's value, and a value that closes its string and adds a member (\"...\",\"ywkey\":\"...\") came back as a member of the document."
---
<!-- Generated from the rule catalog by scripts/update-site-data.sh; edit internal/rules/catalog instead. -->
{% raw %}
<p class="rule-meta"><code>inject.json</code> <span class="badge sev-medium">medium</span> <a class="badge" href="https://cwe.mitre.org/data/definitions/116.html">CWE-116</a> <a class="badge" href="https://cwe.mitre.org/data/definitions/74.html">CWE-74</a></p>

## What it means

A JSON response repeats a parameter's value, and a value that closes its string and adds a member ("...","ywkey":"...") came back as a member of the document. The server builds its JSON by joining strings instead of encoding values. Input can then add or override fields that the page's script, or another service reading the response, trusts (a role, a price, a redirect URL), or break the response for every reader.

## How to fix it

Build JSON with the language's encoder (json.Marshal, JSON.stringify, json.dumps) from data structures, never by concatenating strings, so every value is escaped as a string.

## How yawast finds it

The [`inject.json`](/checks/#inject.json) check (JSON injection): Sends parameters a JSON response repeats with a value that closes its string and adds a member of its own, and reports responses that take the member, or stop parsing, where the plain value's parsed. It runs at the safe level.

## References

- [OWASP ASVS 5.0 - V1.2.3](https://github.com/OWASP/ASVS/blob/v5.0.0/5.0/en/0x10-V1-Encoding-and-Sanitization.md)
- [CWE-116](https://cwe.mitre.org/data/definitions/116.html)
- [CWE-74](https://cwe.mitre.org/data/definitions/74.html)

[All rules](/rules/) · [Suppressing a finding](/ci/#accepting-findings-ignore-rules)
{% endraw %}
