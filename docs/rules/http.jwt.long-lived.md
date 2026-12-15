---
layout: doc
title: "JSON Web Token Valid for Over a Month"
permalink: /rules/http.jwt.long-lived/
section: reference
rule: http.jwt.long-lived
description: "A JSON Web Token the site issued is valid for more than 30 days (its exp is that far after its iat)."
---
<!-- Generated from the rule catalog by scripts/update-site-data.sh; edit internal/rules/catalog instead. -->
{% raw %}
<p class="rule-meta"><code>http.jwt.long-lived</code> <span class="badge sev-info">info</span> <a class="badge" href="https://cwe.mitre.org/data/definitions/613.html">CWE-613</a></p>

## What it means

A JSON Web Token the site issued is valid for more than 30 days (its exp is that far after its iat). A self-contained token can't be ended by signing out, unless the server keeps a list of revoked ones, so one that leaks stays usable that long. OWASP ASVS asks for a maximum session lifetime (V7.3.2).

## How to fix it

Issue short-lived access tokens (minutes to hours), renewed with a refresh token the server can revoke, and check exp on every request.

## How yawast finds it

The [`http.jwt`](/checks/#http.jwt) check (JSON Web Tokens): Examines the JWTs the site issues (cookies, JSON responses, API request headers) for alg "none", HMAC secrets from a list of common ones (tried offline), and a missing expiry. It runs at the passive level.

## References

- [RFC 7519 - 4.1.4 exp (Expiration Time) Claim](https://www.rfc-editor.org/rfc/rfc7519#section-4.1.4)
- [CWE-613](https://cwe.mitre.org/data/definitions/613.html)

## Related findings

- [Unsigned JSON Web Token](/rules/http.jwt.alg-none/) (`http.jwt.alg-none`)
- [JSON Web Token Without Expiry](/rules/http.jwt.no-expiry/) (`http.jwt.no-expiry`)
- [JSON Web Token Signed With a Common Secret](/rules/http.jwt.weak-secret/) (`http.jwt.weak-secret`)

[All rules](/rules/) · [Suppressing a finding](/ci/#accepting-findings-ignore-rules)
{% endraw %}
