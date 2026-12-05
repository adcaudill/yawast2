---
impact: >-
  The browser also sends the cookie over plain HTTP, where anyone on the
  network can read it: a single unencrypted request (an `http://` link, an
  image) is enough to expose a session cookie.
---
The `Secure` attribute tells browsers to send a cookie only over HTTPS.

## How to fix it

Set `Secure` on every cookie of an HTTPS site:

```text
Set-Cookie: session=…; Path=/; Secure; HttpOnly; SameSite=Lax
```

In frameworks: `SESSION_COOKIE_SECURE = True` and `CSRF_COOKIE_SECURE = True`
(Django), `cookie: { secure: true }` (express-session, with
`app.set("trust proxy", 1)` behind a proxy). The `__Host-` name prefix makes
browsers require it.
