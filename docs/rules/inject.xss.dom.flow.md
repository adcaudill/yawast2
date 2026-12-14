---
layout: doc
title: "Possible DOM-Based XSS (Source to Sink in JavaScript)"
permalink: /rules/inject.xss.dom.flow/
section: reference
rule: inject.xss.dom.flow
description: "Static analysis of the page's JavaScript found data from the URL (such as location.hash or location.search), or from a web message whose handler doesn't check the sender (source message.data), flowing to a dangerous sink (innerHTML, document.write, eval, jQuery's html(), ...) with no encoding on the way."
---
<!-- Generated from the rule catalog by scripts/update-site-data.sh; edit internal/rules/catalog instead. -->
{% raw %}
<p class="rule-meta"><code>inject.xss.dom.flow</code> <span class="badge sev-low">low</span> <a class="badge" href="https://cwe.mitre.org/data/definitions/79.html">CWE-79</a></p>

## What it means

Static analysis of the page's JavaScript found data from the URL (such as location.hash or location.search), or from a web message whose handler doesn't check the sender (source message.data), flowing to a dangerous sink (innerHTML, document.write, eval, jQuery's html(), ...) with no encoding on the way. This is a lead, not a confirmation: the code may not run, or may validate the value in ways the analysis does not see. The headless browser check (--enable inject.dom.browser) confirms such flows.

## How to fix it

Review the flow; write untrusted data with safe APIs (textContent, createElement) or sanitize it (DOMPurify) before an HTML sink.

## How yawast finds it

The [`inject.dom.static`](/checks/#inject.dom.static) check (DOM-based XSS and open redirect (static analysis)): Tracks URL-derived values (location.hash, location.search, document.referrer, ...), and web messages whose handler doesn't check the sender, through the site's JavaScript to sinks such as innerHTML, document.write, eval, location, document.cookie, Web Storage, a WebSocket's URL, and document.domain. It runs at the passive level.

## References

- [OWASP - DOM based XSS Prevention Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/DOM_based_XSS_Prevention_Cheat_Sheet.html)
- [CWE-79](https://cwe.mitre.org/data/definitions/79.html)

## Related findings

- [DOM Clobbering Gadget](/rules/inject.dom.clobbering/) (`inject.dom.clobbering`)
- [Possible DOM-Based Cookie Manipulation (Source to document.cookie)](/rules/inject.dom.cookie.flow/) (`inject.dom.cookie.flow`)
- [Possible DOM-Based document.domain Manipulation (Source to document.domain)](/rules/inject.dom.document-domain.flow/) (`inject.dom.document-domain.flow`)
- [Possible DOM-Based Web Storage Manipulation (Source to Storage)](/rules/inject.dom.storage.flow/) (`inject.dom.storage.flow`)
- [Possible DOM-Based WebSocket URL Poisoning (Source to WebSocket Host)](/rules/inject.dom.websocket-url.flow/) (`inject.dom.websocket-url.flow`)
- [Possible DOM-Based Open Redirect (Source to Navigation in JavaScript)](/rules/inject.redirect.dom.flow/) (`inject.redirect.dom.flow`)

[All rules](/rules/) · [Suppressing a finding](/ci/#accepting-findings-ignore-rules)
{% endraw %}
