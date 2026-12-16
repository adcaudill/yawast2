---
layout: doc
title: "Credential in a WebSocket URL"
permalink: /rules/http.websocket.token-in-url/
section: reference
rule: http.websocket.token-in-url
description: "A WebSocket's URL carries a credential (a token, key, or session) in its query string."
---
<!-- Generated from the rule catalog by scripts/update-site-data.sh; edit internal/rules/catalog instead. -->
{% raw %}
<p class="rule-meta"><code>http.websocket.token-in-url</code> <span class="badge sev-low">low</span> <a class="badge" href="https://cwe.mitre.org/data/definitions/598.html">CWE-598</a></p>

## What it means

A WebSocket's URL carries a credential (a token, key, or session) in its query string. URLs are written to the access logs of every proxy, load balancer, and server the connection passes, and kept in tools that record traffic; whoever reads them gets the credential, for as long as it's valid.

## How to fix it

Send the credential after the connection opens, in the first message (as GraphQL's connection_init and socket.io's auth do), or use the session cookie the page already has; if it must be in the URL, make it a single-use ticket that expires in seconds.

## How yawast finds it

The [`http.websocket`](/checks/#http.websocket) check (Cross-site WebSocket hijacking): Finds the site's WebSockets (opened by pages in the browser, in scripts, and at usual paths) and opens each from other origins (random, null, look-alikes, subdomains, http://), with and without the browser's cookies, to find sockets another site's page can use as its visitor; and, on HTTPS sites, sockets that also open, or that the site's code opens, over unencrypted ws://. Sockets the site's pages open with a credential of their own (a token in the URL, the subprotocol, or the first message) are opened again without it and with a made-up one; credentials in socket URLs, and secret fields in what socket servers send, are reported. It runs at the safe level.

## References

- [OWASP - WebSocket Security Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/WebSocket_Security_Cheat_Sheet.html)
- [CWE-598](https://cwe.mitre.org/data/definitions/598.html)

## Related findings

- [WebSocket Accepts a Made-up Credential](/rules/auth.websocket.fake-credential/) (`auth.websocket.fake-credential`)
- [WebSocket Answers Without Its Credential](/rules/auth.websocket.unauthenticated/) (`auth.websocket.unauthenticated`)
- [Cross-Site WebSocket Hijacking](/rules/http.websocket.cswsh/) (`http.websocket.cswsh`)
- [Cross-Site WebSocket Hijacking From the Site's Subdomains](/rules/http.websocket.cswsh-same-site/) (`http.websocket.cswsh-same-site`)
- [WebSocket Accepts Any Origin](/rules/http.websocket.origin-not-checked/) (`http.websocket.origin-not-checked`)
- [Secret Fields in WebSocket Messages](/rules/http.websocket.secret-field/) (`http.websocket.secret-field`)
- [WebSocket Over Unencrypted ws://](/rules/http.websocket.unencrypted/) (`http.websocket.unencrypted`)

[All rules](/rules/) · [Suppressing a finding](/ci/#accepting-findings-ignore-rules)
{% endraw %}
