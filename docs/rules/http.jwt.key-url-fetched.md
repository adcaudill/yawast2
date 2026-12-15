---
layout: doc
title: "JSON Web Token Key Fetched From a URL in the Token"
permalink: /rules/http.jwt.key-url-fetched/
section: reference
rule: http.jwt.key-url-fetched
description: "The server fetches the key to verify a JSON Web Token from the URL the token's own header names: given a token whose jku (a JWK Set) or x5u (an X.509 certificate chain) header pointed at an out-of-band host, it connected to that host (a lookup alone is firm)."
---
<!-- Generated from the rule catalog by scripts/update-site-data.sh; edit internal/rules/catalog instead. -->
{% raw %}
<p class="rule-meta"><code>http.jwt.key-url-fetched</code> <span class="badge sev-high">high</span> <a class="badge" href="https://cwe.mitre.org/data/definitions/347.html">CWE-347</a> <a class="badge" href="https://cwe.mitre.org/data/definitions/918.html">CWE-918</a></p>

## What it means

The server fetches the key to verify a JSON Web Token from the URL the token's own header names: given a token whose jku (a JWK Set) or x5u (an X.509 certificate chain) header pointed at an out-of-band host, it connected to that host (a lookup alone is firm). The host served no keys, so the token wasn't accepted; but an attacker who serves a key set of their own there can sign tokens naming any user or role. The fetch alone also makes the server request any URL an attacker names (server-side request forgery). The evidence names the header.

## How to fix it

Verify tokens only with keys the server trusts (its own, or its identity provider's published set, fetched from a configured URL), and ignore the jku and x5u headers, or allow only exact, configured URLs in them.

## How yawast finds it

The [`http.jwt.forgery`](/checks/#http.jwt.forgery) check (JWT verification): Replays requests that carry a JWT with altered tokens (a wrong signature, alg "none", a key embedded in the header, a kid pointing at /dev/null) and reports the ones the server accepts; with --oob, jku and x5u headers naming an out-of-band URL, reported when the server fetches it; and sends the site's own token again once its exp has passed, when that is within a few minutes. It runs at the safe level.

## References

- [PortSwigger Web Security Academy - JWT authentication bypass via jku header injection](https://portswigger.net/web-security/jwt/lab-jwt-authentication-bypass-via-jku-header-injection)
- [RFC 7515 - JSON Web Signature, section 4.1.2 (jku) and 4.1.5 (x5u)](https://www.rfc-editor.org/rfc/rfc7515#section-4.1.2)
- [CWE-347](https://cwe.mitre.org/data/definitions/347.html)
- [CWE-918](https://cwe.mitre.org/data/definitions/918.html)

## Related findings

- [JSON Web Token Verified With Its Own Key](/rules/http.jwt.embedded-key-accepted/) (`http.jwt.embedded-key-accepted`)
- [Expired JSON Web Token Accepted](/rules/http.jwt.expired-accepted/) (`http.jwt.expired-accepted`)
- [JSON Web Token Key Chosen by a Path in kid](/rules/http.jwt.kid-path-traversal/) (`http.jwt.kid-path-traversal`)
- [Unsigned JSON Web Token Accepted](/rules/http.jwt.none-accepted/) (`http.jwt.none-accepted`)
- [JSON Web Token Signature Not Verified](/rules/http.jwt.signature-not-verified/) (`http.jwt.signature-not-verified`)

[All rules](/rules/) · [Suppressing a finding](/ci/#accepting-findings-ignore-rules)
{% endraw %}
