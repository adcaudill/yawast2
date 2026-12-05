---
impact: >-
  An attacker adds headers to responses for links they send: a `Set-Cookie`
  that fixes the victim's session, a redirect, or, with a blank line, a
  response body of their own (cross-site scripting). Behind a cache, the
  forged response can be served to everyone.
---
The application copies the parameter into a response header (a redirect's
`Location`, a cookie, a language header) without removing line breaks, so a
CR LF in the value starts a new header. yawast confirms it by adding a header
of its own and finding it in the response.

## How to fix it

Use the framework's functions to set headers and redirects, which reject or
strip line breaks (current versions of most frameworks do), and reject CR and
LF in values you put into headers yourself. Values that end up in headers
should be validated for what they are (a language code, a path) rather than
passed through.
