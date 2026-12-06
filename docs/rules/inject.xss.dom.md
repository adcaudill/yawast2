---
layout: doc
title: "DOM-Based Cross-Site Scripting"
permalink: /rules/inject.xss.dom/
section: reference
rule: inject.xss.dom
description: "The page's own JavaScript takes part of the URL (fragment, query), or a web message it doesn't check the sender of, and writes it into a dangerous sink (innerHTML, document.write, eval, ...) without encoding, so a crafted link, or another site that frames or opens the page, runs script in the victim's browser."
---
<!-- Generated from the rule catalog by scripts/update-site-data.sh; edit internal/rules/catalog instead. -->
{% raw %}
<p class="rule-meta"><code>inject.xss.dom</code> <span class="badge sev-medium">medium</span> <a class="badge" href="https://cwe.mitre.org/data/definitions/79.html">CWE-79</a></p>

## What it means

The page's own JavaScript takes part of the URL (fragment, query), or a web message it doesn't check the sender of, and writes it into a dangerous sink (innerHTML, document.write, eval, ...) without encoding, so a crafted link, or another site that frames or opens the page, runs script in the victim's browser. Confirmed in a headless browser: the payload reached the sink as markup, or executed. Fragment payloads and messages never reach the server, so server-side defenses and logs do not see them.

## Impact

As with reflected XSS, an attacker's script runs in the victim's session on your site; with DOM-based XSS the payload often travels in the URL fragment, which never reaches the server, so server-side filters and logs do not see it.

## How it works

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

## How yawast finds it

The [`inject.dom.browser`](/checks/#inject.dom.browser) check (DOM-based XSS and open redirect (headless browser)): Loads pages in headless Chrome with payloads in the fragment, the query, and web messages, and confirms execution, markup reaching a sink, navigation to a marker host, or payloads stored in cookies, Web Storage, document.domain, or a WebSocket's host. It runs at the safe level, off by default (run it with `--enable inject.dom.browser`).

## References

- [OWASP - DOM based XSS Prevention Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/DOM_based_XSS_Prevention_Cheat_Sheet.html)
- [CWE-79](https://cwe.mitre.org/data/definitions/79.html)

## Related findings

- [DOM-Based Cookie Manipulation](/rules/inject.dom.cookie/) (`inject.dom.cookie`)
- [DOM-Based document.domain Manipulation](/rules/inject.dom.document-domain/) (`inject.dom.document-domain`)
- [DOM-Based Web Storage Manipulation](/rules/inject.dom.storage/) (`inject.dom.storage`)
- [DOM-Based WebSocket URL Poisoning](/rules/inject.dom.websocket-url/) (`inject.dom.websocket-url`)
- [DOM-Based Open Redirect](/rules/inject.redirect.dom/) (`inject.redirect.dom`)

[All rules](/rules/) · [Suppressing a finding](/ci/#accepting-findings-ignore-rules)
{% endraw %}
