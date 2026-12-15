---
layout: doc
title: "JSON Web Token Key Chosen by a Path in kid"
permalink: /rules/http.jwt.kid-path-traversal/
section: reference
rule: http.jwt.kid-path-traversal
description: "The server accepted a JSON Web Token signed with an empty key whose kid header was a path to /dev/null: it uses kid to find the key, as a file path (or a database lookup) it doesn't restrict, so a kid naming an empty or known file selects a key anyone has."
---
<!-- Generated from the rule catalog by scripts/update-site-data.sh; edit internal/rules/catalog instead. -->
{% raw %}
<p class="rule-meta"><code>http.jwt.kid-path-traversal</code> <span class="badge sev-high">high</span> <a class="badge" href="https://cwe.mitre.org/data/definitions/347.html">CWE-347</a> <a class="badge" href="https://cwe.mitre.org/data/definitions/22.html">CWE-22</a></p>

## What it means

The server accepted a JSON Web Token signed with an empty key whose kid header was a path to /dev/null: it uses kid to find the key, as a file path (or a database lookup) it doesn't restrict, so a kid naming an empty or known file selects a key anyone has. Anyone can then sign a token, naming any user or role. The same flaw can allow reading files or SQL injection through kid.

## How to fix it

Treat kid as an identifier to look up in a fixed set of keys, never as a path or part of a query, and reject tokens whose kid isn't in the set.

## How yawast finds it

The [`http.jwt.forgery`](/checks/#http.jwt.forgery) check (JWT verification): Replays requests that carry a JWT with altered tokens (a wrong signature, alg "none", a key embedded in the header, a kid pointing at /dev/null) and reports the ones the server accepts; with --oob, jku and x5u headers naming an out-of-band URL, reported when the server fetches it; and sends the site's own token again once its exp has passed, when that is within a few minutes. It runs at the safe level.

## References

- [PortSwigger Web Security Academy - JWT authentication bypass via kid header path traversal](https://portswigger.net/web-security/jwt/lab-jwt-authentication-bypass-via-kid-header-path-traversal)
- [CWE-347](https://cwe.mitre.org/data/definitions/347.html)
- [CWE-22](https://cwe.mitre.org/data/definitions/22.html)

## Related findings

- [JSON Web Token Verified With Its Own Key](/rules/http.jwt.embedded-key-accepted/) (`http.jwt.embedded-key-accepted`)
- [Expired JSON Web Token Accepted](/rules/http.jwt.expired-accepted/) (`http.jwt.expired-accepted`)
- [JSON Web Token Key Fetched From a URL in the Token](/rules/http.jwt.key-url-fetched/) (`http.jwt.key-url-fetched`)
- [Unsigned JSON Web Token Accepted](/rules/http.jwt.none-accepted/) (`http.jwt.none-accepted`)
- [JSON Web Token Signature Not Verified](/rules/http.jwt.signature-not-verified/) (`http.jwt.signature-not-verified`)

[All rules](/rules/) · [Suppressing a finding](/ci/#accepting-findings-ignore-rules)
{% endraw %}
