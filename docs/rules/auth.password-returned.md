---
layout: doc
title: "Password Returned in a Later Response"
permalink: /rules/auth.password-returned/
section: reference
rule: auth.password-returned
description: "The account's password appears in a response after signing in: a page shows it, a form fills it in, or an API returns it."
---
<!-- Generated from the rule catalog by scripts/update-site-data.sh; edit internal/rules/catalog instead. -->
{% raw %}
<p class="rule-meta"><code>auth.password-returned</code> <span class="badge sev-medium">medium</span> <a class="badge" href="https://cwe.mitre.org/data/definitions/200.html">CWE-200</a> <a class="badge" href="https://cwe.mitre.org/data/definitions/256.html">CWE-256</a> <a class="badge" href="https://cwe.mitre.org/data/definitions/257.html">CWE-257</a></p>

## What it means

The account's password appears in a response after signing in: a page shows it, a form fills it in, or an API returns it. The application keeps passwords where they can be read back, not as one-way hashes, and anyone who sees the response (over a shoulder, in a cache, a proxy's log, or the browser's history) has the password. A breach of the database gives every user's.

## How to fix it

Store passwords as salted, slow hashes (Argon2id, scrypt, bcrypt), so they can't be shown, and never send a password back to the client: leave password fields empty, and change passwords through a form that asks for the current one.

## How yawast finds it

The [`auth.password-returned`](/checks/#auth.password-returned) check (Password returned in a later response): Finds the sign-in password in the pages and API responses of a signed-in scan, where the application shows or fills it in rather than keeping a hash. No requests of its own. It runs at the passive level.

## References

- [OWASP - Password Storage Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Password_Storage_Cheat_Sheet.html)
- [CWE-200](https://cwe.mitre.org/data/definitions/200.html)
- [CWE-256](https://cwe.mitre.org/data/definitions/256.html)
- [CWE-257](https://cwe.mitre.org/data/definitions/257.html)

[All rules](/rules/) · [Suppressing a finding](/ci/#accepting-findings-ignore-rules)
{% endraw %}
