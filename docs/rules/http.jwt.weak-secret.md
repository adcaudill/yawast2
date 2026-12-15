---
layout: doc
title: "JSON Web Token Signed With a Common Secret"
permalink: /rules/http.jwt.weak-secret/
section: reference
rule: http.jwt.weak-secret
description: "A JSON Web Token the site issues or uses is signed (HMAC) with a known secret: a tutorial's or framework template's default, or one of about 100,000 secrets found in public code (wallarm/jwt-secrets); the evidence names it."
---
<!-- Generated from the rule catalog by scripts/update-site-data.sh; edit internal/rules/catalog instead. -->
{% raw %}
<p class="rule-meta"><code>http.jwt.weak-secret</code> <span class="badge sev-high">high</span> <a class="badge" href="https://cwe.mitre.org/data/definitions/521.html">CWE-521</a> <a class="badge" href="https://cwe.mitre.org/data/definitions/347.html">CWE-347</a></p>

## What it means

A JSON Web Token the site issues or uses is signed (HMAC) with a known secret: a tutorial's or framework template's default, or one of about 100,000 secrets found in public code (wallarm/jwt-secrets); the evidence names it. Anyone who knows the secret can forge tokens with any claims, and sign in as any user.

## Impact

Anyone who knows the secret can sign their own tokens with any claims: sign in as any user, including administrators, without a password.

## How it works

The site's JSON Web Tokens are signed with HMAC using a known secret, which
yawast found by checking the token's signature offline, without sending
anything: yawast's own list of defaults from tutorials and framework
templates, then the roughly 100,000 secrets of
[wallarm/jwt-secrets](https://github.com/wallarm/jwt-secrets), collected
from public code and documentation. The finding names the secret: anyone
can look it up the same way.

## How to fix it

Sign tokens with a long random secret (32 bytes or more from a secure random
generator), kept in your secrets manager rather than in code, and rotate it
now, which invalidates every existing token. Consider asymmetric signatures
(RS256, ES256, EdDSA), so the services that verify tokens can't sign them.
Configure verification to accept only the algorithm you use.

## How yawast finds it

The [`http.jwt`](/checks/#http.jwt) check (JSON Web Tokens): Examines the JWTs the site issues (cookies, JSON responses, API request headers) for alg "none", HMAC secrets from a list of common ones (tried offline), and a missing expiry. It runs at the passive level.

## References

- [CWE-521](https://cwe.mitre.org/data/definitions/521.html)
- [CWE-347](https://cwe.mitre.org/data/definitions/347.html)

## Related findings

- [Unsigned JSON Web Token](/rules/http.jwt.alg-none/) (`http.jwt.alg-none`)
- [JSON Web Token Valid for Over a Month](/rules/http.jwt.long-lived/) (`http.jwt.long-lived`)
- [JSON Web Token Without Expiry](/rules/http.jwt.no-expiry/) (`http.jwt.no-expiry`)

[All rules](/rules/) · [Suppressing a finding](/ci/#accepting-findings-ignore-rules)
{% endraw %}
