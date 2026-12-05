---
impact: >-
  An attacker can read data the application never meant to show (other users'
  records, password hashes, secrets in the database), change or delete it, and
  sometimes bypass sign-in. Depending on the database and its privileges, SQL
  injection can also read files or run commands on the database server.
---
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
