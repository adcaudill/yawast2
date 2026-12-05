---
impact: >-
  Another site can load your pages in a hidden frame and trick users into
  clicking buttons on them (clickjacking): changing settings, confirming
  payments, or granting permissions while they think they're using the other
  site.
---
Pages that may not be framed should say so, with `X-Frame-Options` or the
Content-Security-Policy `frame-ancestors` directive, which supersedes it.

## How to fix it

```text
Content-Security-Policy: frame-ancestors 'none'
X-Frame-Options: DENY
```

Use `frame-ancestors 'self'` (and `X-Frame-Options: SAMEORIGIN`) if your own
pages frame each other, or list the origins that may frame you. Sending both
headers covers older browsers.
