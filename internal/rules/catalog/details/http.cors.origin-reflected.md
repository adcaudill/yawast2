---
impact: >-
  Any website a signed-in user visits can read your API's responses as that
  user (personal data, tokens, anything the API returns) because your server
  tells the browser that every origin is trusted with credentials.
---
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
