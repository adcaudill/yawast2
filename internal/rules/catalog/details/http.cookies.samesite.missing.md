---
impact: >-
  Without SameSite, browsers that don't default to Lax send the cookie with
  requests that other sites trigger, which is what cross-site request forgery
  needs: another site can submit forms to yours as a signed-in user.
---
`SameSite` controls whether a cookie is sent with cross-site requests.
`Lax` (sent on top-level navigation, not on cross-site form posts or
subrequests) suits most session cookies; `Strict` sends it only from your own
site.

## How to fix it

```text
Set-Cookie: session=…; Path=/; Secure; HttpOnly; SameSite=Lax
```

Use `SameSite=None; Secure` only for cookies that must work in cross-site
contexts (embedded widgets, some single sign-on flows), and protect those
endpoints with CSRF tokens.
