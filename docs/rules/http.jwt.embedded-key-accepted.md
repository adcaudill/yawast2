---
layout: doc
title: "JSON Web Token Verified With Its Own Key"
permalink: /rules/http.jwt.embedded-key-accepted/
section: reference
rule: http.jwt.embedded-key-accepted
description: "The server accepted a JSON Web Token signed with a key yawast made, sent in the token's own jwk header: it verifies tokens with whatever key they carry."
---
<!-- Generated from the rule catalog by scripts/update-site-data.sh; edit internal/rules/catalog instead. -->
{% raw %}
<p class="rule-meta"><code>http.jwt.embedded-key-accepted</code> <span class="badge sev-high">high</span> <a class="badge" href="https://cwe.mitre.org/data/definitions/347.html">CWE-347</a></p>

## What it means

The server accepted a JSON Web Token signed with a key yawast made, sent in the token's own jwk header: it verifies tokens with whatever key they carry. Anyone can sign a token, naming any user or role, with a key of their own.

## How to fix it

Verify tokens only with keys the server trusts (its own, or its identity provider's published set), and ignore the jwk, jku, and x5u headers, or check them against that set.

## How yawast finds it

The [`http.jwt.forgery`](/checks/#http.jwt.forgery) check (JWT verification): Replays requests that carry a JWT with altered tokens (a wrong signature, alg "none", a key embedded in the header, a kid pointing at /dev/null) and reports the ones the server accepts; with --oob, jku and x5u headers naming an out-of-band URL, reported when the server fetches it; and sends the site's own token again once its exp has passed, when that is within a few minutes. It runs at the safe level.

## References

- [PortSwigger Web Security Academy - JWT authentication bypass via jwk header injection](https://portswigger.net/web-security/jwt/lab-jwt-authentication-bypass-via-jwk-header-injection)
- [CWE-347](https://cwe.mitre.org/data/definitions/347.html)

## Related findings

- [Expired JSON Web Token Accepted](/rules/http.jwt.expired-accepted/) (`http.jwt.expired-accepted`)
- [JSON Web Token Key Fetched From a URL in the Token](/rules/http.jwt.key-url-fetched/) (`http.jwt.key-url-fetched`)
- [JSON Web Token Key Chosen by a Path in kid](/rules/http.jwt.kid-path-traversal/) (`http.jwt.kid-path-traversal`)
- [Unsigned JSON Web Token Accepted](/rules/http.jwt.none-accepted/) (`http.jwt.none-accepted`)
- [JSON Web Token Signature Not Verified](/rules/http.jwt.signature-not-verified/) (`http.jwt.signature-not-verified`)

[All rules](/rules/) · [Suppressing a finding](/ci/#accepting-findings-ignore-rules)
{% endraw %}
