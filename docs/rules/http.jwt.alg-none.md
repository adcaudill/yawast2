---
layout: doc
title: "Unsigned JSON Web Token"
permalink: /rules/http.jwt.alg-none/
section: reference
rule: http.jwt.alg-none
description: "The site issues or uses a JSON Web Token with the algorithm \"none\": it carries no signature, so anyone can change its claims (user, roles, expiry)."
---
<!-- Generated from the rule catalog by scripts/update-site-data.sh; edit internal/rules/catalog instead. -->
{% raw %}
<p class="rule-meta"><code>http.jwt.alg-none</code> <span class="badge sev-high">high</span> <a class="badge" href="https://cwe.mitre.org/data/definitions/347.html">CWE-347</a></p>

## What it means

The site issues or uses a JSON Web Token with the algorithm "none": it carries no signature, so anyone can change its claims (user, roles, expiry). If the server accepts such tokens, an attacker can sign in as anyone.

## How to fix it

Sign every token, and have the server accept only the algorithm it expects (reject "none" explicitly; most JWT libraries take an allowlist).

## How yawast finds it

The [`http.jwt`](/checks/#http.jwt) check (JSON Web Tokens): Examines the JWTs the site issues (cookies, JSON responses, API request headers) for alg "none", HMAC secrets from a list of common ones (tried offline), and a missing expiry. It runs at the passive level.

## References

- [OWASP JSON Web Token Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/JSON_Web_Token_for_Java_Cheat_Sheet.html)
- [CWE-347](https://cwe.mitre.org/data/definitions/347.html)

## Related findings

- [JSON Web Token Valid for Over a Month](/rules/http.jwt.long-lived/) (`http.jwt.long-lived`)
- [JSON Web Token Without Expiry](/rules/http.jwt.no-expiry/) (`http.jwt.no-expiry`)
- [JSON Web Token Signed With a Common Secret](/rules/http.jwt.weak-secret/) (`http.jwt.weak-secret`)

[All rules](/rules/) · [Suppressing a finding](/ci/#accepting-findings-ignore-rules)
{% endraw %}
