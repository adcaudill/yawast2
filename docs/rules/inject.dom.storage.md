---
layout: doc
title: "DOM-Based Web Storage Manipulation"
permalink: /rules/inject.dom.storage/
section: reference
rule: inject.dom.storage
description: "The page's JavaScript stores part of the URL, or a web message it doesn't check the sender of, in localStorage or sessionStorage, so a crafted link plants data that later code reads back as trusted."
---
<!-- Generated from the rule catalog by scripts/update-site-data.sh; edit internal/rules/catalog instead. -->
{% raw %}
<p class="rule-meta"><code>inject.dom.storage</code> <span class="badge sev-info">info</span> <a class="badge" href="https://cwe.mitre.org/data/definitions/20.html">CWE-20</a></p>

## What it means

The page's JavaScript stores part of the URL, or a web message it doesn't check the sender of, in localStorage or sessionStorage, so a crafted link plants data that later code reads back as trusted. Harmless alone; when stored values reach an HTML sink later, it becomes stored DOM XSS that survives reloads. Confirmed in a headless browser: the marker was stored.

## How to fix it

Treat values read from Web Storage as untrusted, and validate what is stored from the URL or messages.

## How yawast finds it

The [`inject.dom.browser`](/checks/#inject.dom.browser) check (DOM-based XSS and open redirect (headless browser)): Loads pages in headless Chrome with payloads in the fragment, the query, and web messages, and confirms execution, markup reaching a sink, navigation to a marker host, or payloads stored in cookies, Web Storage, document.domain, or a WebSocket's host. It runs at the safe level, off by default (run it with `--enable inject.dom.browser`).

## References

- [CWE-20](https://cwe.mitre.org/data/definitions/20.html)

## Related findings

- [DOM-Based Cookie Manipulation](/rules/inject.dom.cookie/) (`inject.dom.cookie`)
- [DOM-Based document.domain Manipulation](/rules/inject.dom.document-domain/) (`inject.dom.document-domain`)
- [DOM-Based WebSocket URL Poisoning](/rules/inject.dom.websocket-url/) (`inject.dom.websocket-url`)
- [DOM-Based Open Redirect](/rules/inject.redirect.dom/) (`inject.redirect.dom`)
- [DOM-Based Cross-Site Scripting](/rules/inject.xss.dom/) (`inject.xss.dom`)

[All rules](/rules/) · [Suppressing a finding](/ci/#accepting-findings-ignore-rules)
{% endraw %}
