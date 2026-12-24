---
layout: doc
title: "CSV (Formula) Injection"
permalink: /rules/inject.csv/
section: reference
rule: inject.csv
description: "A value stored through the site is written into a cell of a CSV export as it is, so a value that starts with =, +, -, or @ is a formula to the spreadsheet that opens the file."
---
<!-- Generated from the rule catalog by scripts/update-site-data.sh; edit internal/rules/catalog instead. -->
{% raw %}
<p class="rule-meta"><code>inject.csv</code> <span class="badge sev-medium">medium</span> <a class="badge" href="https://cwe.mitre.org/data/definitions/1236.html">CWE-1236</a></p>

## What it means

A value stored through the site is written into a cell of a CSV export as it is, so a value that starts with =, +, -, or @ is a formula to the spreadsheet that opens the file. The scan stored =ywmarker (a name no spreadsheet knows) and found it at the start of a cell. A user's crafted value can make a colleague's spreadsheet run commands (DDE, on older setups) or send the sheet's data to another site (HYPERLINK, WEBSERVICE, IMPORTXML).

## How to fix it

When writing CSV, prefix any cell that starts with =, +, -, @, a tab, or a carriage return with a single quote, and quote every cell, as OWASP's CSV Injection guidance describes (RFC 4180 quoting alone isn't enough).

## How yawast finds it

The [`inject.xss.stored`](/checks/#inject.xss.stored) check (Stored cross-site scripting): Submits a character-survival probe through each field of each form, query, and JSON body, fetches the site's pages again, as each of the scan's accounts and as the browser draws them, to find where each is shown and what its filtering lets through, then confirms with inert markup that leaves the page working (and, where it shows as text, a Markdown and a BBCode link to a javascript: URL); whether anyone sees it is checked without the scan's session. Where a CSV export shows a stored value, a formula (=marker) is stored, and reported when the export writes it as it is. It runs at the intrusive level.

## References

- [OWASP CSV Injection](https://community.owasp.org/attacks/CSV_Injection)
- [OWASP ASVS 5.0 - V1.2.10](https://github.com/OWASP/ASVS/blob/v5.0.0/5.0/en/0x10-V1-Encoding-and-Sanitization.md)
- [CWE-1236](https://cwe.mitre.org/data/definitions/1236.html)

## Related findings

- [Stored Cross-Site Scripting](/rules/inject.xss.stored/) (`inject.xss.stored`)

[All rules](/rules/) · [Suppressing a finding](/ci/#accepting-findings-ignore-rules)
{% endraw %}
