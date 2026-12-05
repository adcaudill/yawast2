---
impact: >-
  Without a Content-Security-Policy, any script that gets into a page (through
  cross-site scripting or a compromised third-party script) runs with the
  page's full privileges, and nothing limits where the page loads code from or
  sends data to.
---
A Content-Security-Policy tells browsers which scripts, styles, frames, and
connections a page may use. It is a second line of defense: it doesn't fix
XSS, but a strict policy stops most injected scripts from running.

## How to fix it

Start with a nonce-based policy, which works with most applications:

```text
Content-Security-Policy: script-src 'nonce-{random}' 'strict-dynamic'; object-src 'none'; base-uri 'none'
```

Generate a new random nonce for each response and add it to your `<script>`
tags (`<script nonce="{random}">`). `'strict-dynamic'` lets those scripts
load others. Roll it out with `Content-Security-Policy-Report-Only` first to
see what would break. Avoid `'unsafe-inline'` and `'unsafe-eval'` in
`script-src`: they disable most of the protection. yawast's `http.csp.*`
rules review a policy you already have.
