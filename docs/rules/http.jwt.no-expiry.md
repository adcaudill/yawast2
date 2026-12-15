---
layout: doc
title: "JSON Web Token Without Expiry"
permalink: /rules/http.jwt.no-expiry/
section: reference
rule: http.jwt.no-expiry
description: "A JSON Web Token the site issues or uses has no expiry claim (exp), so it is valid forever unless the server tracks revocation: a token that leaks (from logs, a shared device, or a browser extension) can be replayed indefinitely."
---
<!-- Generated from the rule catalog by scripts/update-site-data.sh; edit internal/rules/catalog instead. -->
{% raw %}
<p class="rule-meta"><code>http.jwt.no-expiry</code> <span class="badge sev-low">low</span> <a class="badge" href="https://cwe.mitre.org/data/definitions/613.html">CWE-613</a></p>

## What it means

A JSON Web Token the site issues or uses has no expiry claim (exp), so it is valid forever unless the server tracks revocation: a token that leaks (from logs, a shared device, or a browser extension) can be replayed indefinitely.

## How to fix it

Give tokens a short lifetime with the exp claim, and refresh them as needed.

## How yawast finds it

The [`http.jwt`](/checks/#http.jwt) check (JSON Web Tokens): Examines the JWTs the site issues (cookies, JSON responses, API request headers) for alg "none", HMAC secrets from a list of common ones (tried offline), and a missing expiry. It runs at the passive level.

## References

- [CWE-613](https://cwe.mitre.org/data/definitions/613.html)

## Related findings

- [Unsigned JSON Web Token](/rules/http.jwt.alg-none/) (`http.jwt.alg-none`)
- [JSON Web Token Valid for Over a Month](/rules/http.jwt.long-lived/) (`http.jwt.long-lived`)
- [JSON Web Token Signed With a Common Secret](/rules/http.jwt.weak-secret/) (`http.jwt.weak-secret`)

[All rules](/rules/) · [Suppressing a finding](/ci/#accepting-findings-ignore-rules)
{% endraw %}
