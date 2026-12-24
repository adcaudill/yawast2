---
layout: doc
title: "SQL Injection (Second-Order)"
permalink: /rules/inject.sqli.second-order/
section: reference
rule: inject.sqli.second-order
description: "A value the application stores safely is read back later and put into SQL unsafely, by another page or request: text with a quote stored through one input breaks the query of the page named in the evidence."
---
<!-- Generated from the rule catalog by scripts/update-site-data.sh; edit internal/rules/catalog instead. -->
{% raw %}
<p class="rule-meta"><code>inject.sqli.second-order</code> <span class="badge sev-high">high</span> <a class="badge" href="https://cwe.mitre.org/data/definitions/89.html">CWE-89</a></p>

## What it means

A value the application stores safely is read back later and put into SQL unsafely, by another page or request: text with a quote stored through one input breaks the query of the page named in the evidence. The page that stores shows nothing wrong, so testing one request at a time misses it. Anyone who can store a value there (a display name, an address, a comment) can change that later query: read or change any data the database account can reach, often as whoever views the page (an administrator's report). The evidence names the input that stores, the page that uses the value, and how it was confirmed: a database error quoting the marker stored (certain), or the page changing with the quotes stored and coming back with them doubled, twice.

## How to fix it

Use parameterized queries for every query, including those built from values the application read from its own database: stored data is still input. Don't escape values on the way in instead; escape-on-input is undone the moment the value is read back.

## How yawast finds it

The [`inject.sqli.second-order`](/checks/#inject.sqli.second-order) check (Second-order SQL injection): Stores text with quotes and a marker through each input that stores, then fetches the site's pages again for database errors naming the marker; forms that edit a record are switched between the quotes and the quotes doubled to confirm, and put back. It runs at the intrusive level.

The [`inject.stored-later`](/checks/#inject.stored-later) check (Stored values shown later): Fetches the site's pages once more at the end of the scan, as each of the scan's accounts, for stored cross-site scripting and second-order SQL injection that show only some time after the value was stored. It runs at the intrusive level.

## References

- [OWASP - SQL Injection Prevention Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/SQL_Injection_Prevention_Cheat_Sheet.html)
- [PortSwigger - SQL injection (second order)](https://portswigger.net/kb/issues/00100210_sql-injection-second-order)
- [CWE-89](https://cwe.mitre.org/data/definitions/89.html)

## Related findings

- [Stored Cross-Site Scripting](/rules/inject.xss.stored/) (`inject.xss.stored`)

[All rules](/rules/) · [Suppressing a finding](/ci/#accepting-findings-ignore-rules)
{% endraw %}
