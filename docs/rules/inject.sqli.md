---
layout: doc
title: "SQL Injection"
permalink: /rules/inject.sqli/
section: reference
rule: inject.sqli
description: "User input reaches a SQL query without proper parameterization."
---
<!-- Generated from the rule catalog by scripts/update-site-data.sh; edit internal/rules/catalog instead. -->
{% raw %}
<p class="rule-meta"><code>inject.sqli</code> <span class="badge sev-high">high</span> <a class="badge" href="https://cwe.mitre.org/data/definitions/89.html">CWE-89</a></p>

## What it means

User input reaches a SQL query without proper parameterization. The evidence records the technique used to confirm it: a database error triggered by SQL metacharacters (error-based), consistently different responses for true and false injected conditions (boolean-based), or response delays that follow an injected SLEEP (time-based). Attackers can typically read, and often modify, any data the application's database account can access.

## Impact

An attacker can read data the application never meant to show (other users' records, password hashes, secrets in the database), change or delete it, and sometimes bypass sign-in. Depending on the database and its privileges, SQL injection can also read files or run commands on the database server.

## How it works

The application builds a SQL query by inserting the parameter's value into the
query text, so characters in the value (a quote, a comment, `OR 1=1`) change
the query itself. yawast confirms it in one of three ways, named in the
finding's `technique`: a database error caused by a quote (error-based),
responses that follow true and false conditions (boolean-based), or a delay
the database was told to make (time-based).

## How to fix it

Use parameterized queries (prepared statements) everywhere input reaches SQL;
the database then treats the value as data, never as SQL.

```python
# Python (DB-API)
cursor.execute("SELECT * FROM products WHERE id = %s", (product_id,))
```

```javascript
// Node.js (pg)
await client.query("SELECT * FROM products WHERE id = $1", [productId]);
```

```java
// Java (JDBC)
PreparedStatement ps = conn.prepareStatement("SELECT * FROM products WHERE id = ?");
ps.setInt(1, productId);
```

ORMs are safe when used as intended, but not their raw-SQL escape hatches
(string-built `whereRaw`, `.raw()`, `execute()`): pass values as parameters
there too. Identifiers (table and column names, `ORDER BY` columns) cannot be
parameters, so map them from an allowlist. Run the application's database
account with the least privilege it needs.

## How yawast finds it

The [`inject.sqli`](/checks/#inject.sqli) check (SQL injection): Tests parameters for SQL injection using database error messages, boolean (true/false) response differences, and, at the intrusive level, time delays. It runs at the safe level.

## References

- [OWASP - SQL Injection Prevention Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/SQL_Injection_Prevention_Cheat_Sheet.html)
- [CWE-89](https://cwe.mitre.org/data/definitions/89.html)

[All rules](/rules/) · [Suppressing a finding](/ci/#accepting-findings-ignore-rules)
{% endraw %}
