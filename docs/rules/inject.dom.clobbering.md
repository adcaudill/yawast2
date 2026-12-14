---
layout: doc
title: "DOM Clobbering Gadget"
permalink: /rules/inject.dom.clobbering/
section: reference
rule: inject.dom.clobbering
description: "A script reads a global it may not find (window.config || {}, or document.settings ?? a default) and uses what it reads in a sink: as HTML, as a script's or link's URL, or as a navigation."
---
<!-- Generated from the rule catalog by scripts/update-site-data.sh; edit internal/rules/catalog instead. -->
{% raw %}
<p class="rule-meta"><code>inject.dom.clobbering</code> <span class="badge sev-low">low</span> <a class="badge" href="https://cwe.mitre.org/data/definitions/79.html">CWE-79</a> <a class="badge" href="https://cwe.mitre.org/data/definitions/471.html">CWE-471</a></p>

## What it means

A script reads a global it may not find (window.config || {}, or document.settings ?? a default) and uses what it reads in a sink: as HTML, as a script's or link's URL, or as a navigation. An element with that id or name, in markup an attacker can get onto the page (a comment, a profile, HTML a sanitizer lets through, which keeps id and name), takes the global's place: the anchor's href becomes the URL the script loads or navigates to (DOM clobbering), turning harmless HTML injection into script execution. Found by static analysis: another script may define the global first, hence tentative. OWASP ASVS asks for scripts written to avoid DOM clobbering (V3.2.3).

## How to fix it

Declare the page's configuration explicitly (const config = {...} in a script, or read it from a data attribute or JSON script element), check its type before use (config instanceof Object, typeof url === "string"), and don't look globals up on window or document; configure HTML sanitizers to drop id and name, or namespace them.

## How yawast finds it

The [`inject.dom.static`](/checks/#inject.dom.static) check (DOM-based XSS and open redirect (static analysis)): Tracks URL-derived values (location.hash, location.search, document.referrer, ...), and web messages whose handler doesn't check the sender, through the site's JavaScript to sinks such as innerHTML, document.write, eval, location, document.cookie, Web Storage, a WebSocket's URL, and document.domain. It runs at the passive level.

## References

- [PortSwigger - DOM clobbering](https://portswigger.net/web-security/dom-based/dom-clobbering)
- [OWASP DOM Clobbering Prevention Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/DOM_Clobbering_Prevention_Cheat_Sheet.html)
- [CWE-79](https://cwe.mitre.org/data/definitions/79.html)
- [CWE-471](https://cwe.mitre.org/data/definitions/471.html)

## Related findings

- [Possible DOM-Based Cookie Manipulation (Source to document.cookie)](/rules/inject.dom.cookie.flow/) (`inject.dom.cookie.flow`)
- [Possible DOM-Based document.domain Manipulation (Source to document.domain)](/rules/inject.dom.document-domain.flow/) (`inject.dom.document-domain.flow`)
- [Possible DOM-Based Web Storage Manipulation (Source to Storage)](/rules/inject.dom.storage.flow/) (`inject.dom.storage.flow`)
- [Possible DOM-Based WebSocket URL Poisoning (Source to WebSocket Host)](/rules/inject.dom.websocket-url.flow/) (`inject.dom.websocket-url.flow`)
- [Possible DOM-Based Open Redirect (Source to Navigation in JavaScript)](/rules/inject.redirect.dom.flow/) (`inject.redirect.dom.flow`)
- [Possible DOM-Based XSS (Source to Sink in JavaScript)](/rules/inject.xss.dom.flow/) (`inject.xss.dom.flow`)

[All rules](/rules/) · [Suppressing a finding](/ci/#accepting-findings-ignore-rules)
{% endraw %}
