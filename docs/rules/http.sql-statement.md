---
layout: doc
title: "SQL Statement in Request Parameter"
permalink: /rules/http.sql-statement/
section: reference
rule: http.sql-statement
description: "A request the site has its visitors send (a form's value, a link's query, an API request its scripts make) holds a whole SQL statement."
---
<!-- Generated from the rule catalog by scripts/update-site-data.sh; edit internal/rules/catalog instead. -->
{% raw %}
<p class="rule-meta"><code>http.sql-statement</code> <span class="badge sev-medium">medium</span> <a class="badge" href="https://cwe.mitre.org/data/definitions/89.html">CWE-89</a> <a class="badge" href="https://cwe.mitre.org/data/definitions/602.html">CWE-602</a></p>

## What it means

A request the site has its visitors send (a form's value, a link's query, an API request its scripts make) holds a whole SQL statement. A server that takes SQL from the client runs what it's sent: anyone can change the statement to read or change any data the database account reaches, with no injection needed.

## How to fix it

Build queries on the server, from parameters the client sends as values (bound parameters), and choose among fixed queries by name rather than accepting SQL.

## How yawast finds it

The [`http.sql-params`](/checks/#http.sql-params) check (SQL statements in request parameters): Finds whole SQL statements in the values the site's own forms, links, and scripts send: a server that takes SQL from the client runs whatever it's sent. No requests of its own. It runs at the passive level.

## References

- [OWASP - SQL Injection Prevention Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/SQL_Injection_Prevention_Cheat_Sheet.html)
- [CWE-89](https://cwe.mitre.org/data/definitions/89.html)
- [CWE-602](https://cwe.mitre.org/data/definitions/602.html)

[All rules](/rules/) · [Suppressing a finding](/ci/#accepting-findings-ignore-rules)
{% endraw %}
