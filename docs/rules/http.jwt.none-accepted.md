---
layout: doc
title: "Unsigned JSON Web Token Accepted"
permalink: /rules/http.jwt.none-accepted/
section: reference
rule: http.jwt.none-accepted
description: "The server accepted a JSON Web Token with the algorithm \"none\" and no signature."
---
<!-- Generated from the rule catalog by scripts/update-site-data.sh; edit internal/rules/catalog instead. -->
{% raw %}
<p class="rule-meta"><code>http.jwt.none-accepted</code> <span class="badge sev-high">high</span> <a class="badge" href="https://cwe.mitre.org/data/definitions/347.html">CWE-347</a> <a class="badge" href="https://cwe.mitre.org/data/definitions/327.html">CWE-327</a></p>

## What it means

The server accepted a JSON Web Token with the algorithm "none" and no signature. Its JWT library takes the algorithm from the token itself, so anyone can write a token, naming any user or role, and mark it as needing no signature.

## How to fix it

Tell the JWT library which algorithm to expect (an allowlist of one), rather than taking it from the token, and reject "none" in any case.

## How yawast finds it

The [`http.jwt.forgery`](/checks/#http.jwt.forgery) check (JWT verification): Replays requests that carry a JWT with altered tokens (a wrong signature, alg "none", a key embedded in the header, a kid pointing at /dev/null) and reports the ones the server accepts; with --oob, jku and x5u headers naming an out-of-band URL, reported when the server fetches it; and sends the site's own token again once its exp has passed, when that is within a few minutes. It runs at the safe level.

## References

- [PortSwigger Web Security Academy - JWT attacks](https://portswigger.net/web-security/jwt)
- [CWE-347](https://cwe.mitre.org/data/definitions/347.html)
- [CWE-327](https://cwe.mitre.org/data/definitions/327.html)

## Related findings

- [JSON Web Token Verified With Its Own Key](/rules/http.jwt.embedded-key-accepted/) (`http.jwt.embedded-key-accepted`)
- [Expired JSON Web Token Accepted](/rules/http.jwt.expired-accepted/) (`http.jwt.expired-accepted`)
- [JSON Web Token Key Fetched From a URL in the Token](/rules/http.jwt.key-url-fetched/) (`http.jwt.key-url-fetched`)
- [JSON Web Token Key Chosen by a Path in kid](/rules/http.jwt.kid-path-traversal/) (`http.jwt.kid-path-traversal`)
- [JSON Web Token Signature Not Verified](/rules/http.jwt.signature-not-verified/) (`http.jwt.signature-not-verified`)

[All rules](/rules/) · [Suppressing a finding](/ci/#accepting-findings-ignore-rules)
{% endraw %}
