---
layout: doc
title: "DOM-Based Open Redirect"
permalink: /rules/inject.redirect.dom/
section: reference
rule: inject.redirect.dom
description: "The page's JavaScript navigates to a URL taken from the page's own URL (fragment or query), or from a web message it doesn't check the sender of, so a crafted link or another site sends the victim anywhere, including javascript: URLs that run script."
---
<!-- Generated from the rule catalog by scripts/update-site-data.sh; edit internal/rules/catalog instead. -->
{% raw %}
<p class="rule-meta"><code>inject.redirect.dom</code> <span class="badge sev-medium">medium</span> <a class="badge" href="https://cwe.mitre.org/data/definitions/601.html">CWE-601</a></p>

## What it means

The page's JavaScript navigates to a URL taken from the page's own URL (fragment or query), or from a web message it doesn't check the sender of, so a crafted link or another site sends the victim anywhere, including javascript: URLs that run script. Confirmed in a headless browser, which attempted to navigate to the marker host.

## How to fix it

Navigate only to relative paths or allowlisted hosts, after parsing the URL; never to javascript URLs.

## How yawast finds it

The [`inject.dom.browser`](/checks/#inject.dom.browser) check (DOM-based XSS and open redirect (headless browser)): Loads pages in headless Chrome with payloads in the fragment, the query, and web messages, and confirms execution, markup reaching a sink, navigation to a marker host, or payloads stored in cookies, Web Storage, document.domain, or a WebSocket's host. It runs at the safe level, off by default (run it with `--enable inject.dom.browser`).

## References

- [CWE-601](https://cwe.mitre.org/data/definitions/601.html)

## Related findings

- [DOM-Based Cookie Manipulation](/rules/inject.dom.cookie/) (`inject.dom.cookie`)
- [DOM-Based document.domain Manipulation](/rules/inject.dom.document-domain/) (`inject.dom.document-domain`)
- [DOM-Based Web Storage Manipulation](/rules/inject.dom.storage/) (`inject.dom.storage`)
- [DOM-Based WebSocket URL Poisoning](/rules/inject.dom.websocket-url/) (`inject.dom.websocket-url`)
- [DOM-Based Cross-Site Scripting](/rules/inject.xss.dom/) (`inject.xss.dom`)

[All rules](/rules/) · [Suppressing a finding](/ci/#accepting-findings-ignore-rules)
{% endraw %}
