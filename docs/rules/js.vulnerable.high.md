---
layout: doc
title: "JavaScript Library with High-Severity Vulnerabilities"
permalink: /rules/js.vulnerable.high/
section: reference
rule: js.vulnerable.high
description: "A JavaScript library version with known high-severity vulnerabilities is in use (identified with Retire.js data)."
---
<!-- Generated from the rule catalog by scripts/update-site-data.sh; edit internal/rules/catalog instead. -->
{% raw %}
<p class="rule-meta"><code>js.vulnerable.high</code> <span class="badge sev-high">high</span> <a class="badge" href="https://cwe.mitre.org/data/definitions/1104.html">CWE-1104</a></p>

## What it means

A JavaScript library version with known high-severity vulnerabilities is in use (identified with Retire.js data). The evidence lists the library, version, how it was identified, the vulnerability identifiers, and the first version that fixes all of them.

## How to fix it

Upgrade the library to a version without known vulnerabilities (see fixed_in), or remove it.

## How yawast finds it

The [`js.libraries`](/checks/#js.libraries) check (Vulnerable JavaScript libraries): Identifies JavaScript libraries by URL, filename, content, and hash (Retire.js data) and reports versions with known vulnerabilities. It runs at the passive level.

## References

- [Retire.js](https://retirejs.github.io/retire.js/)
- [CWE-1104](https://cwe.mitre.org/data/definitions/1104.html)

## Related findings

- [JavaScript Library with Low-Severity Vulnerabilities](/rules/js.vulnerable.low/) (`js.vulnerable.low`)
- [JavaScript Library with Medium-Severity Vulnerabilities](/rules/js.vulnerable.medium/) (`js.vulnerable.medium`)

[All rules](/rules/) · [Suppressing a finding](/ci/#accepting-findings-ignore-rules)
{% endraw %}
