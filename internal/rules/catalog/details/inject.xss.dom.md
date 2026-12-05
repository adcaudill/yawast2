---
impact: >-
  As with reflected XSS, an attacker's script runs in the victim's session on
  your site; with DOM-based XSS the payload often travels in the URL fragment,
  which never reaches the server, so server-side filters and logs do not see
  it.
---
The page's own JavaScript takes a value an attacker controls (a source such
as `location.hash`, `location.search`, or `postMessage` data) and passes it to
a sink that interprets it as HTML or code: `innerHTML`, `outerHTML`,
`document.write`, `insertAdjacentHTML`, `eval`, `setTimeout` with a string,
or a `javascript:` URL. The finding names the source and sink yawast traced.

## How to fix it

Write text as text: use `textContent` or `innerText` instead of `innerHTML`,
and `element.setAttribute` for attributes. When HTML is needed, sanitize it
with a maintained library such as DOMPurify. Never pass strings to `eval`,
`new Function`, or string forms of `setTimeout` and `setInterval`. Trusted
Types (`require-trusted-types-for 'script'` in the CSP) makes browsers refuse
strings at these sinks, which finds the remaining cases.
