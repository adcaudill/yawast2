---
layout: doc
title: "Cross-Site WebSocket Hijacking From the Site's Subdomains"
permalink: /rules/http.websocket.cswsh-same-site/
section: reference
rule: http.websocket.cswsh-same-site
description: "The WebSocket knows who is connecting only by the browser's cookies, and accepts handshakes from pages that aren't the site's, but browsers send those cookies only from the site itself and its subdomains: the cookies are SameSite=Lax or Strict, or only a subdomain (or the site over http://) was accepted."
---
<!-- Generated from the rule catalog by scripts/update-site-data.sh; edit internal/rules/catalog instead. -->
{% raw %}
<p class="rule-meta"><code>http.websocket.cswsh-same-site</code> <span class="badge sev-medium">medium</span> <a class="badge" href="https://cwe.mitre.org/data/definitions/1385.html">CWE-1385</a> <a class="badge" href="https://cwe.mitre.org/data/definitions/346.html">CWE-346</a></p>

## What it means

The WebSocket knows who is connecting only by the browser's cookies, and accepts handshakes from pages that aren't the site's, but browsers send those cookies only from the site itself and its subdomains: the cookies are SameSite=Lax or Strict, or only a subdomain (or the site over http://) was accepted. A page on any subdomain, one taken over or with a cross-site scripting flaw, or an attacker on the network answering for http://, can open the socket as the visitor and read and send what the visitor's connection can.

## How to fix it

Check the Origin header of every WebSocket handshake against an exact list of the site's origins (not every subdomain, and never http://), and refuse others with 403 before switching protocols; or have the page send a token in the first message or the URL, so cookies alone don't authenticate the socket.

## How yawast finds it

The [`http.websocket`](/checks/#http.websocket) check (Cross-site WebSocket hijacking): Finds the site's WebSockets (opened by pages in the browser, in scripts, and at usual paths) and opens each from other origins (random, null, look-alikes, subdomains, http://), with and without the browser's cookies, to find sockets another site's page can use as its visitor; and, on HTTPS sites, sockets that also open, or that the site's code opens, over unencrypted ws://. Sockets the site's pages open with a credential of their own (a token in the URL, the subprotocol, or the first message) are opened again without it and with a made-up one; credentials in socket URLs, and secret fields in what socket servers send, are reported. It runs at the safe level.

## References

- [PortSwigger - Cross-site WebSocket hijacking](https://portswigger.net/web-security/websockets/cross-site-websocket-hijacking)
- [OWASP WebSocket Security Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/WebSocket_Security_Cheat_Sheet.html)
- [CWE-1385](https://cwe.mitre.org/data/definitions/1385.html)
- [CWE-346](https://cwe.mitre.org/data/definitions/346.html)

## Related findings

- [WebSocket Accepts a Made-up Credential](/rules/auth.websocket.fake-credential/) (`auth.websocket.fake-credential`)
- [WebSocket Answers Without Its Credential](/rules/auth.websocket.unauthenticated/) (`auth.websocket.unauthenticated`)
- [Cross-Site WebSocket Hijacking](/rules/http.websocket.cswsh/) (`http.websocket.cswsh`)
- [WebSocket Accepts Any Origin](/rules/http.websocket.origin-not-checked/) (`http.websocket.origin-not-checked`)
- [Secret Fields in WebSocket Messages](/rules/http.websocket.secret-field/) (`http.websocket.secret-field`)
- [Credential in a WebSocket URL](/rules/http.websocket.token-in-url/) (`http.websocket.token-in-url`)
- [WebSocket Over Unencrypted ws://](/rules/http.websocket.unencrypted/) (`http.websocket.unencrypted`)

[All rules](/rules/) · [Suppressing a finding](/ci/#accepting-findings-ignore-rules)
{% endraw %}
