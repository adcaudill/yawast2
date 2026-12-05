---
impact: >-
  Browsers may guess ("sniff") a response's type from its content, so a file
  served as text or an image can be run as a script or rendered as HTML; with
  user uploads, that can become cross-site scripting.
---
`X-Content-Type-Options: nosniff` tells browsers to trust the
`Content-Type` header and not to guess.

## How to fix it

Send it on every response, and send accurate `Content-Type` headers:

```nginx
add_header X-Content-Type-Options "nosniff" always;
```

Most frameworks' security middleware (helmet, Django's `SecurityMiddleware`,
Spring Security) adds it by default.
