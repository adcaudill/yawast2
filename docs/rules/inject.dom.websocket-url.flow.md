---
layout: doc
title: "Possible DOM-Based WebSocket URL Poisoning (Source to WebSocket Host)"
permalink: /rules/inject.dom.websocket-url.flow/
section: reference
rule: inject.dom.websocket-url.flow
description: "Static analysis found data from the URL, or from an unchecked web message, used as the host of a new WebSocket."
---
<!-- Generated from the rule catalog by scripts/update-site-data.sh; edit internal/rules/catalog instead. -->
{% raw %}
<p class="rule-meta"><code>inject.dom.websocket-url.flow</code> <span class="badge sev-low">low</span> <a class="badge" href="https://cwe.mitre.org/data/definitions/20.html">CWE-20</a> <a class="badge" href="https://cwe.mitre.org/data/definitions/346.html">CWE-346</a></p>

## What it means

Static analysis found data from the URL, or from an unchecked web message, used as the host of a new WebSocket. A lead, not a confirmation.

## How to fix it

Connect only to fixed or allowlisted hosts.

## How yawast finds it

The [`inject.dom.static`](/checks/#inject.dom.static) check (DOM-based XSS and open redirect (static analysis)): Tracks URL-derived values (location.hash, location.search, document.referrer, ...), and web messages whose handler doesn't check the sender, through the site's JavaScript to sinks such as innerHTML, document.write, eval, location, document.cookie, Web Storage, a WebSocket's URL, and document.domain. It runs at the passive level.

## References

- [CWE-20](https://cwe.mitre.org/data/definitions/20.html)
- [CWE-346](https://cwe.mitre.org/data/definitions/346.html)

## Related findings

- [DOM Clobbering Gadget](/rules/inject.dom.clobbering/) (`inject.dom.clobbering`)
- [Possible DOM-Based Cookie Manipulation (Source to document.cookie)](/rules/inject.dom.cookie.flow/) (`inject.dom.cookie.flow`)
- [Possible DOM-Based document.domain Manipulation (Source to document.domain)](/rules/inject.dom.document-domain.flow/) (`inject.dom.document-domain.flow`)
- [Possible DOM-Based Web Storage Manipulation (Source to Storage)](/rules/inject.dom.storage.flow/) (`inject.dom.storage.flow`)
- [Possible DOM-Based Open Redirect (Source to Navigation in JavaScript)](/rules/inject.redirect.dom.flow/) (`inject.redirect.dom.flow`)
- [Possible DOM-Based XSS (Source to Sink in JavaScript)](/rules/inject.xss.dom.flow/) (`inject.xss.dom.flow`)

[All rules](/rules/) · [Suppressing a finding](/ci/#accepting-findings-ignore-rules)
{% endraw %}
