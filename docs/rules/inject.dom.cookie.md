---
layout: doc
title: "DOM-Based Cookie Manipulation"
permalink: /rules/inject.dom.cookie/
section: reference
rule: inject.dom.cookie
description: "The page's JavaScript writes part of the URL, or a web message it doesn't check the sender of, into document.cookie, so a crafted link sets cookies in the victim's browser."
---
<!-- Generated from the rule catalog by scripts/update-site-data.sh; edit internal/rules/catalog instead. -->
{% raw %}
<p class="rule-meta"><code>inject.dom.cookie</code> <span class="badge sev-low">low</span> <a class="badge" href="https://cwe.mitre.org/data/definitions/565.html">CWE-565</a> <a class="badge" href="https://cwe.mitre.org/data/definitions/20.html">CWE-20</a></p>

## What it means

The page's JavaScript writes part of the URL, or a web message it doesn't check the sender of, into document.cookie, so a crafted link sets cookies in the victim's browser. Depending on how the site uses them, that can fix the victim's session, change settings, or reach a sink that trusts cookie values (an XSS that cookies feed, a CSRF token compared to a cookie). Confirmed in a headless browser: the marker reached document.cookie.

## How to fix it

Don't build cookies from the URL or messages; if a setting must come from the URL, validate it against the values it can take, and encode it (encodeURIComponent) so it can't add attributes or other cookies.

## How yawast finds it

The [`inject.dom.browser`](/checks/#inject.dom.browser) check (DOM-based XSS and open redirect (headless browser)): Loads pages in headless Chrome with payloads in the fragment, the query, and web messages, and confirms execution, markup reaching a sink, navigation to a marker host, or payloads stored in cookies, Web Storage, document.domain, or a WebSocket's host. It runs at the safe level, off by default (run it with `--enable inject.dom.browser`).

## References

- [CWE-565](https://cwe.mitre.org/data/definitions/565.html)
- [CWE-20](https://cwe.mitre.org/data/definitions/20.html)

## Related findings

- [DOM-Based document.domain Manipulation](/rules/inject.dom.document-domain/) (`inject.dom.document-domain`)
- [DOM-Based Web Storage Manipulation](/rules/inject.dom.storage/) (`inject.dom.storage`)
- [DOM-Based WebSocket URL Poisoning](/rules/inject.dom.websocket-url/) (`inject.dom.websocket-url`)
- [DOM-Based Open Redirect](/rules/inject.redirect.dom/) (`inject.redirect.dom`)
- [DOM-Based Cross-Site Scripting](/rules/inject.xss.dom/) (`inject.xss.dom`)

[All rules](/rules/) · [Suppressing a finding](/ci/#accepting-findings-ignore-rules)
{% endraw %}
