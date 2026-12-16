---
layout: doc
title: "WebSocket Accepts Any Origin"
permalink: /rules/http.websocket.origin-not-checked/
section: reference
rule: http.websocket.origin-not-checked
description: "The WebSocket accepts a handshake from another site's page, and answers it as it answers the site's own, so any website its visitors open can use it from their browsers."
---
<!-- Generated from the rule catalog by scripts/update-site-data.sh; edit internal/rules/catalog instead. -->
{% raw %}
<p class="rule-meta"><code>http.websocket.origin-not-checked</code> <span class="badge sev-low">low</span> <a class="badge" href="https://cwe.mitre.org/data/definitions/1385.html">CWE-1385</a></p>

## What it means

The WebSocket accepts a handshake from another site's page, and answers it as it answers the site's own, so any website its visitors open can use it from their browsers. yawast didn't show that it depends on cookies (the scan had no session, or the socket answered the same without them), so this is cross-site WebSocket hijacking only if the socket, or a message sent on it, is authenticated by the browser's cookies or its network position (an intranet service).

## How to fix it

Check the Origin header of every WebSocket handshake against an exact list of the site's origins, and refuse others with 403 before switching protocols, unless the socket is meant for any site (a public feed). Run a signed-in scan to see whether it depends on the session.

## How yawast finds it

The [`http.websocket`](/checks/#http.websocket) check (Cross-site WebSocket hijacking): Finds the site's WebSockets (opened by pages in the browser, in scripts, and at usual paths) and opens each from other origins (random, null, look-alikes, subdomains, http://), with and without the browser's cookies, to find sockets another site's page can use as its visitor; and, on HTTPS sites, sockets that also open, or that the site's code opens, over unencrypted ws://. Sockets the site's pages open with a credential of their own (a token in the URL, the subprotocol, or the first message) are opened again without it and with a made-up one; credentials in socket URLs, and secret fields in what socket servers send, are reported. It runs at the safe level.

## References

- [RFC 6455, section 10.2 - Origin considerations](https://www.rfc-editor.org/rfc/rfc6455#section-10.2)
- [OWASP WebSocket Security Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/WebSocket_Security_Cheat_Sheet.html)
- [CWE-1385](https://cwe.mitre.org/data/definitions/1385.html)

## Related findings

- [WebSocket Accepts a Made-up Credential](/rules/auth.websocket.fake-credential/) (`auth.websocket.fake-credential`)
- [WebSocket Answers Without Its Credential](/rules/auth.websocket.unauthenticated/) (`auth.websocket.unauthenticated`)
- [Cross-Site WebSocket Hijacking](/rules/http.websocket.cswsh/) (`http.websocket.cswsh`)
- [Cross-Site WebSocket Hijacking From the Site's Subdomains](/rules/http.websocket.cswsh-same-site/) (`http.websocket.cswsh-same-site`)
- [Secret Fields in WebSocket Messages](/rules/http.websocket.secret-field/) (`http.websocket.secret-field`)
- [Credential in a WebSocket URL](/rules/http.websocket.token-in-url/) (`http.websocket.token-in-url`)
- [WebSocket Over Unencrypted ws://](/rules/http.websocket.unencrypted/) (`http.websocket.unencrypted`)

[All rules](/rules/) · [Suppressing a finding](/ci/#accepting-findings-ignore-rules)
{% endraw %}
