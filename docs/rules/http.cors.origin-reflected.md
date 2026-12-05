---
layout: doc
title: "CORS Reflects Arbitrary Origins with Credentials"
permalink: /rules/http.cors.origin-reflected/
section: reference
rule: http.cors.origin-reflected
description: "The response reflects an arbitrary Origin (or \"null\") in Access-Control-Allow-Origin and allows credentials, so any website can make authenticated requests and read the responses, including user data and CSRF tokens."
---
<!-- Generated from the rule catalog by scripts/update-site-data.sh; edit internal/rules/catalog instead. -->
{% raw %}
<p class="rule-meta"><code>http.cors.origin-reflected</code> <span class="badge sev-high">high</span> <a class="badge" href="https://cwe.mitre.org/data/definitions/942.html">CWE-942</a></p>

## What it means

The response reflects an arbitrary Origin (or "null") in Access-Control-Allow-Origin and allows credentials, so any website can make authenticated requests and read the responses, including user data and CSRF tokens.

## Impact

Any website a signed-in user visits can read your API's responses as that user (personal data, tokens, anything the API returns) because your server tells the browser that every origin is trusted with credentials.

## How it works

The server copies the request's `Origin` header into
`Access-Control-Allow-Origin` and also sends
`Access-Control-Allow-Credentials: true`. yawast confirms it with a random
foreign origin (and `null`, which sandboxed frames and local files send).

## How to fix it

Allow only the origins that need access, compared exactly:

```javascript
// Express (cors)
app.use(cors({ origin: ["https://app.example.com"], credentials: true }));
```

Don't match origins with `startsWith`, `endsWith`, or unanchored regular
expressions (`evil-example.com` and `example.com.evil.net` slip through),
and never allow `null` with credentials.

## How yawast finds it

The [`http.cors`](/checks/#http.cors) check (CORS policy): Reports Access-Control-Allow-Origin: * and probes pages with a foreign Origin to find origins reflected together with Access-Control-Allow-Credentials. It runs at the safe level.

## References

- [PortSwigger - CORS vulnerabilities](https://portswigger.net/web-security/cors)
- [CWE-942](https://cwe.mitre.org/data/definitions/942.html)

## Related findings

- [CORS Allows Any Origin](/rules/http.cors.wildcard/) (`http.cors.wildcard`)

[All rules](/rules/) · [Suppressing a finding](/ci/#accepting-findings-ignore-rules)
{% endraw %}
