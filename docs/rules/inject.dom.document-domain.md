---
layout: doc
title: "DOM-Based document.domain Manipulation"
permalink: /rules/inject.dom.document-domain/
section: reference
rule: inject.dom.document-domain
description: "The page's JavaScript sets document.domain from the URL, or from a web message it doesn't check the sender of."
---
<!-- Generated from the rule catalog by scripts/update-site-data.sh; edit internal/rules/catalog instead. -->
{% raw %}
<p class="rule-meta"><code>inject.dom.document-domain</code> <span class="badge sev-low">low</span> <a class="badge" href="https://cwe.mitre.org/data/definitions/20.html">CWE-20</a></p>

## What it means

The page's JavaScript sets document.domain from the URL, or from a web message it doesn't check the sender of. Where browsers still honor it, relaxing document.domain lets pages on sibling subdomains (including a compromised or user-content one) script this page. Modern browsers ignore it unless the site opts out of origin-keyed agent clusters. Confirmed in a headless browser: the marker reached document.domain.

## How to fix it

Remove document.domain; use postMessage with origin checks to talk across subdomains.

## How yawast finds it

The [`inject.dom.browser`](/checks/#inject.dom.browser) check (DOM-based XSS and open redirect (headless browser)): Loads pages in headless Chrome with payloads in the fragment, the query, and web messages, and confirms execution, markup reaching a sink, navigation to a marker host, or payloads stored in cookies, Web Storage, document.domain, or a WebSocket's host. It runs at the safe level, off by default (run it with `--enable inject.dom.browser`).

## References

- [CWE-20](https://cwe.mitre.org/data/definitions/20.html)

## Related findings

- [DOM-Based Cookie Manipulation](/rules/inject.dom.cookie/) (`inject.dom.cookie`)
- [DOM-Based Web Storage Manipulation](/rules/inject.dom.storage/) (`inject.dom.storage`)
- [DOM-Based WebSocket URL Poisoning](/rules/inject.dom.websocket-url/) (`inject.dom.websocket-url`)
- [DOM-Based Open Redirect](/rules/inject.redirect.dom/) (`inject.redirect.dom`)
- [DOM-Based Cross-Site Scripting](/rules/inject.xss.dom/) (`inject.xss.dom`)

[All rules](/rules/) · [Suppressing a finding](/ci/#accepting-findings-ignore-rules)
{% endraw %}
