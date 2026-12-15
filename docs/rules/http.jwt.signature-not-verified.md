---
layout: doc
title: "JSON Web Token Signature Not Verified"
permalink: /rules/http.jwt.signature-not-verified/
section: reference
rule: http.jwt.signature-not-verified
description: "The server accepted a JSON Web Token whose signature was replaced with random bytes: it reads the token's claims without checking that the site signed them."
---
<!-- Generated from the rule catalog by scripts/update-site-data.sh; edit internal/rules/catalog instead. -->
{% raw %}
<p class="rule-meta"><code>http.jwt.signature-not-verified</code> <span class="badge sev-high">high</span> <a class="badge" href="https://cwe.mitre.org/data/definitions/347.html">CWE-347</a></p>

## What it means

The server accepted a JSON Web Token whose signature was replaced with random bytes: it reads the token's claims without checking that the site signed them. Anyone can then write their own token, naming any user or role, and the server will believe it.

## How to fix it

Verify every token's signature before using its claims, with the key and the one algorithm the server expects. Use the JWT library's verify function, never its decode function, for tokens that come from requests.

## How yawast finds it

The [`http.jwt.forgery`](/checks/#http.jwt.forgery) check (JWT verification): Replays requests that carry a JWT with altered tokens (a wrong signature, alg "none", a key embedded in the header, a kid pointing at /dev/null) and reports the ones the server accepts; with --oob, jku and x5u headers naming an out-of-band URL, reported when the server fetches it; and sends the site's own token again once its exp has passed, when that is within a few minutes. It runs at the safe level.

## References

- [PortSwigger Web Security Academy - JWT attacks](https://portswigger.net/web-security/jwt)
- [OWASP JSON Web Token Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/JSON_Web_Token_for_Java_Cheat_Sheet.html)
- [CWE-347](https://cwe.mitre.org/data/definitions/347.html)

## Related findings

- [JSON Web Token Verified With Its Own Key](/rules/http.jwt.embedded-key-accepted/) (`http.jwt.embedded-key-accepted`)
- [Expired JSON Web Token Accepted](/rules/http.jwt.expired-accepted/) (`http.jwt.expired-accepted`)
- [JSON Web Token Key Fetched From a URL in the Token](/rules/http.jwt.key-url-fetched/) (`http.jwt.key-url-fetched`)
- [JSON Web Token Key Chosen by a Path in kid](/rules/http.jwt.kid-path-traversal/) (`http.jwt.kid-path-traversal`)
- [Unsigned JSON Web Token Accepted](/rules/http.jwt.none-accepted/) (`http.jwt.none-accepted`)

[All rules](/rules/) · [Suppressing a finding](/ci/#accepting-findings-ignore-rules)
{% endraw %}
