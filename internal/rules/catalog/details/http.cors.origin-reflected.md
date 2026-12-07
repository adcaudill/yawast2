---
impact: >-
  Any website a signed-in user visits can read your API's responses as that
  user (personal data, tokens, anything the API returns) because your server
  tells the browser that every origin, or one an attacker can register, is
  trusted with credentials.
---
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
