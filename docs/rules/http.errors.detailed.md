---
layout: doc
title: "Detailed Error Message"
permalink: /rules/http.errors.detailed/
section: reference
rule: http.errors.detailed
description: "A response contains a detailed error message, such as a stack trace, a framework error page, or a database error."
---
<!-- Generated from the rule catalog by scripts/update-site-data.sh; edit internal/rules/catalog instead. -->
{% raw %}
<p class="rule-meta"><code>http.errors.detailed</code> <span class="badge sev-low">low</span> <a class="badge" href="https://cwe.mitre.org/data/definitions/209.html">CWE-209</a></p>

## What it means

A response contains a detailed error message, such as a stack trace, a framework error page, or a database error. These reveal internal paths, code structure, library versions, and queries, and errors triggered by scanner input indicate unhandled edge cases worth investigating. The evidence records the platform, the matched text, and whether a normal page or a scanner probe triggered it.

## How to fix it

Handle errors centrally and return generic error pages in production; log details server-side (disable debug modes such as ASP.NET customErrors Off, PHP display_errors, and framework debug pages).

## How yawast finds it

The [`http.errors`](/checks/#http.errors) check (Detailed error messages): Detects stack traces and framework or database error messages in collected pages and in server errors triggered during the scan. It runs at the passive level.

## References

- [OWASP - Error Handling Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Error_Handling_Cheat_Sheet.html)
- [CWE-209](https://cwe.mitre.org/data/definitions/209.html)

[All rules](/rules/) · [Suppressing a finding](/ci/#accepting-findings-ignore-rules)
{% endraw %}
