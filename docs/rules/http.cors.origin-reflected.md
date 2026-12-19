---
layout: doc
title: "CORS Reflects Arbitrary Origins with Credentials"
permalink: /rules/http.cors.origin-reflected/
section: reference
rule: http.cors.origin-reflected
description: "The response allows, with credentials, an origin any attacker can have: an arbitrary one, \"null\" (a sandboxed iframe or a local file sends it), or one that only resembles the site's, such as https://example.com.attacker.net (the allow-list compares the start of the origin), https://attackerexample.com (it compares the end), or https://www.example.com.attacker.net (a subdomain pattern isn't anchored at the end)."
---
<!-- Generated from the rule catalog by scripts/update-site-data.sh; edit internal/rules/catalog instead. -->
{% raw %}
<p class="rule-meta"><code>http.cors.origin-reflected</code> <span class="badge sev-high">high</span> <a class="badge" href="https://cwe.mitre.org/data/definitions/942.html">CWE-942</a></p>

## What it means

The response allows, with credentials, an origin any attacker can have: an arbitrary one, "null" (a sandboxed iframe or a local file sends it), or one that only resembles the site's, such as https://example.com.attacker.net (the allow-list compares the start of the origin), https://attackerexample.com (it compares the end), or https://www.example.com.attacker.net (a subdomain pattern isn't anchored at the end). Any website, or one registered for the purpose, can make authenticated requests and read the responses, including user data and CSRF tokens.

## Impact

Any website a signed-in user visits can read your API's responses as that user (personal data, tokens, anything the API returns) because your server tells the browser that every origin, or one an attacker can register, is trusted with credentials.

## How it works

The server allows, with `Access-Control-Allow-Credentials: true`, an origin
any attacker can have. yawast tries a random foreign origin, `null` (which
sandboxed frames and local files send), and three look-alikes of the site's
own: its name followed by another domain (`https://example.com.<random>.example.net`,
which an allow-list checked with `startsWith` lets in), another domain
ending in it (`https://<random>example.com`, which `endsWith` lets in), and a
subdomain's name followed by another domain
(`https://<random>.example.com.<random>.example.net`, which a subdomain
pattern without `$` lets in, as Python's `re.match` and Flask-CORS's
patterns are anchored only at the start). The `allowed` field of the
evidence says which one worked.

## How to fix it

Allow only the origins that need access, compared exactly:

```javascript
// Express (cors)
app.use(cors({ origin: ["https://app.example.com"], credentials: true }));
```

Don't match origins with `startsWith`, `endsWith`, or regular expressions
not anchored at both ends (`evilexample.com`, `example.com.evil.net`, and
`www.example.com.evil.net` slip through), and never allow `null` with
credentials.

## How yawast finds it

The [`http.cors`](/checks/#http.cors) check (CORS policy): Reports Access-Control-Allow-Origin: * and probes pages with foreign, null, look-alike (prefix and suffix matches, characters browsers accept in host names, unescaped dots), subdomain, and http:// origins, to find those allowed together with Access-Control-Allow-Credentials, and sends a private network preflight to see whether any origin may reach the site from a public page. It runs at the safe level.

## References

- [PortSwigger - CORS vulnerabilities](https://portswigger.net/web-security/cors)
- [CWE-942](https://cwe.mitre.org/data/definitions/942.html)

## Related findings

- [CORS Trusts an http:// Origin with Credentials](/rules/http.cors.http-origin-trusted/) (`http.cors.http-origin-trusted`)
- [CORS Allows Private Network Access From Any Origin](/rules/http.cors.private-network/) (`http.cors.private-network`)
- [CORS Trusts Every Subdomain with Credentials](/rules/http.cors.subdomain-trusted/) (`http.cors.subdomain-trusted`)
- [CORS Allows Any Origin](/rules/http.cors.wildcard/) (`http.cors.wildcard`)

[All rules](/rules/) · [Suppressing a finding](/ci/#accepting-findings-ignore-rules)
{% endraw %}
