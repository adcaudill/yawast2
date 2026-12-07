---
layout: doc
title: "NoSQL Injection"
permalink: /rules/inject.nosqli/
section: reference
rule: inject.nosqli
description: "User input reaches a document database's query as structure, not as a value: a query operator ({\"$ne\": ...} in JSON, or name[$ne]=..."
---
<!-- Generated from the rule catalog by scripts/update-site-data.sh; edit internal/rules/catalog instead. -->
{% raw %}
<p class="rule-meta"><code>inject.nosqli</code> <span class="badge sev-high">high</span> <a class="badge" href="https://cwe.mitre.org/data/definitions/943.html">CWE-943</a></p>

## What it means

User input reaches a document database's query as structure, not as a value: a query operator ({"$ne": ...} in JSON, or name[$ne]=... in a query string or form, which Express, PHP, and Rack parse into the same object), or JavaScript in a $where expression. The evidence records how it was confirmed: MongoDB naming an invented operator in its error, responses that follow $ne and $eq, a JavaScript syntax error or condition, or a JavaScript delay. Attackers can bypass logins (a password that is "not equal" to anything), read other records, and, through $where, run JavaScript in the database.

## How to fix it

Accept only the types expected: cast query inputs to strings (or numbers) before they reach the query, or reject objects (for Express, mongo-sanitize, or a schema validator; for PHP, refuse arrays). Never build $where, $function, or $accumulator code from input; disable server-side JavaScript (security.javascriptEnabled: false) if it isn't needed.

## How yawast finds it

The [`inject.nosqli`](/checks/#inject.nosqli) check (NoSQL injection): Sends query operators as objects (JSON, and name[$op] in query strings and forms) and JavaScript conditions for $where, and looks for MongoDB errors, operator-dependent responses, and (intrusive) delays. It runs at the safe level.

## References

- [OWASP - Testing for NoSQL Injection](https://owasp.org/www-project-web-security-testing-guide/latest/4-Web_Application_Security_Testing/07-Input_Validation_Testing/05.6-Testing_for_NoSQL_Injection)
- [CWE-943](https://cwe.mitre.org/data/definitions/943.html)

[All rules](/rules/) · [Suppressing a finding](/ci/#accepting-findings-ignore-rules)
{% endraw %}
