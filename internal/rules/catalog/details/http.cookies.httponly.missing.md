---
impact: >-
  Scripts can read the cookie, so any cross-site scripting flaw can steal it;
  for a session cookie, that means taking over the user's session from
  anywhere.
---
The `HttpOnly` attribute hides a cookie from JavaScript (`document.cookie`)
while browsers still send it with requests. Session and authentication
cookies almost never need to be read by scripts.

## How to fix it

Set `HttpOnly` on every cookie scripts don't need to read:

```text
Set-Cookie: session=…; Path=/; Secure; HttpOnly; SameSite=Lax
```

In frameworks: `SESSION_COOKIE_HTTPONLY = True` (Django, the default),
`cookie: { httpOnly: true }` (express-session), `HttpOnly = true` in
ASP.NET's cookie options.
