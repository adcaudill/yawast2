---
layout: doc
title: "DOM-Based WebSocket URL Poisoning"
permalink: /rules/inject.dom.websocket-url/
section: reference
rule: inject.dom.websocket-url
description: "The page's JavaScript opens a WebSocket to a host taken from the URL, or from a web message it doesn't check the sender of, so a crafted link connects the victim's page to the attacker's server."
---
<!-- Generated from the rule catalog by scripts/update-site-data.sh; edit internal/rules/catalog instead. -->
{% raw %}
<p class="rule-meta"><code>inject.dom.websocket-url</code> <span class="badge sev-medium">medium</span> <a class="badge" href="https://cwe.mitre.org/data/definitions/20.html">CWE-20</a> <a class="badge" href="https://cwe.mitre.org/data/definitions/346.html">CWE-346</a></p>

## What it means

The page's JavaScript opens a WebSocket to a host taken from the URL, or from a web message it doesn't check the sender of, so a crafted link connects the victim's page to the attacker's server. The attacker then receives whatever the page sends over the socket (messages, sometimes tokens) and controls what it receives, which the page usually trusts. Confirmed in a headless browser: the WebSocket's URL had the marker as its host.

## How to fix it

Connect only to fixed hosts, or to hosts in an allowlist after parsing the URL; never take the host from the URL or a message.

## How yawast finds it

The [`inject.dom.browser`](/checks/#inject.dom.browser) check (DOM-based XSS and open redirect (headless browser)): Loads pages in headless Chrome with payloads in the fragment, the query, and web messages, and confirms execution, markup reaching a sink, navigation to a marker host, or payloads stored in cookies, Web Storage, document.domain, or a WebSocket's host. It runs at the safe level, off by default (run it with `--enable inject.dom.browser`).

## References

- [CWE-20](https://cwe.mitre.org/data/definitions/20.html)
- [CWE-346](https://cwe.mitre.org/data/definitions/346.html)

## Related findings

- [DOM-Based Cookie Manipulation](/rules/inject.dom.cookie/) (`inject.dom.cookie`)
- [DOM-Based document.domain Manipulation](/rules/inject.dom.document-domain/) (`inject.dom.document-domain`)
- [DOM-Based Web Storage Manipulation](/rules/inject.dom.storage/) (`inject.dom.storage`)
- [DOM-Based Open Redirect](/rules/inject.redirect.dom/) (`inject.redirect.dom`)
- [DOM-Based Cross-Site Scripting](/rules/inject.xss.dom/) (`inject.xss.dom`)

[All rules](/rules/) · [Suppressing a finding](/ci/#accepting-findings-ignore-rules)
{% endraw %}
