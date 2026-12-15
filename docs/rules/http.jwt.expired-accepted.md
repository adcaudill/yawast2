---
layout: doc
title: "Expired JSON Web Token Accepted"
permalink: /rules/http.jwt.expired-accepted/
section: reference
rule: http.jwt.expired-accepted
description: "The server accepted a JSON Web Token whose expiry (exp) had passed: the site's own token, sent again two minutes after its exp (when that came within a few minutes of the scan using it), got the same response as before it expired; or, where the token's HMAC secret is a common one (http.jwt.weak-secret), its claims with exp an hour ago, signed with that secret."
---
<!-- Generated from the rule catalog by scripts/update-site-data.sh; edit internal/rules/catalog instead. -->
{% raw %}
<p class="rule-meta"><code>http.jwt.expired-accepted</code> <span class="badge sev-medium">medium</span> <a class="badge" href="https://cwe.mitre.org/data/definitions/613.html">CWE-613</a> <a class="badge" href="https://cwe.mitre.org/data/definitions/324.html">CWE-324</a></p>

## What it means

The server accepted a JSON Web Token whose expiry (exp) had passed: the site's own token, sent again two minutes after its exp (when that came within a few minutes of the scan using it), got the same response as before it expired; or, where the token's HMAC secret is a common one (http.jwt.weak-secret), its claims with exp an hour ago, signed with that secret. The server doesn't enforce the expiry, so a token stays valid forever once it leaks, from a log, a browser, or a former employee. OWASP ASVS asks that a token's validity period be enforced (V9.2.1).

## How to fix it

Validate exp (and nbf) on every token, with a small clock skew allowance at most, as JWT libraries do by default when not told otherwise; keep token lifetimes short. Replace the common secret too.

## How yawast finds it

The [`http.jwt.forgery`](/checks/#http.jwt.forgery) check (JWT verification): Replays requests that carry a JWT with altered tokens (a wrong signature, alg "none", a key embedded in the header, a kid pointing at /dev/null) and reports the ones the server accepts; with --oob, jku and x5u headers naming an out-of-band URL, reported when the server fetches it; and sends the site's own token again once its exp has passed, when that is within a few minutes. It runs at the safe level.

## References

- [RFC 7519 - 4.1.4 exp (Expiration Time) Claim](https://www.rfc-editor.org/rfc/rfc7519#section-4.1.4)
- [OWASP ASVS 5.0 - V9.2.1](https://github.com/OWASP/ASVS/blob/v5.0.0/5.0/en/0x18-V9-Self-contained-Tokens.md)
- [CWE-613](https://cwe.mitre.org/data/definitions/613.html)
- [CWE-324](https://cwe.mitre.org/data/definitions/324.html)

## Related findings

- [JSON Web Token Verified With Its Own Key](/rules/http.jwt.embedded-key-accepted/) (`http.jwt.embedded-key-accepted`)
- [JSON Web Token Key Fetched From a URL in the Token](/rules/http.jwt.key-url-fetched/) (`http.jwt.key-url-fetched`)
- [JSON Web Token Key Chosen by a Path in kid](/rules/http.jwt.kid-path-traversal/) (`http.jwt.kid-path-traversal`)
- [Unsigned JSON Web Token Accepted](/rules/http.jwt.none-accepted/) (`http.jwt.none-accepted`)
- [JSON Web Token Signature Not Verified](/rules/http.jwt.signature-not-verified/) (`http.jwt.signature-not-verified`)

[All rules](/rules/) · [Suppressing a finding](/ci/#accepting-findings-ignore-rules)
{% endraw %}
