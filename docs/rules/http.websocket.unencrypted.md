---
layout: doc
title: "WebSocket Over Unencrypted ws://"
permalink: /rules/http.websocket.unencrypted/
section: reference
rule: http.websocket.unencrypted
description: "The site is served over HTTPS, but one of its WebSockets also opens over plain ws://, or the site's code opens it that way."
---
<!-- Generated from the rule catalog by scripts/update-site-data.sh; edit internal/rules/catalog instead. -->
{% raw %}
<p class="rule-meta"><code>http.websocket.unencrypted</code> <span class="badge sev-medium">medium</span> <a class="badge" href="https://cwe.mitre.org/data/definitions/319.html">CWE-319</a></p>

## What it means

The site is served over HTTPS, but one of its WebSockets also opens over plain ws://, or the site's code opens it that way. Over ws://, the socket's messages, and the cookies sent with its handshake, cross the network unencrypted: anyone on the path can read and change them, or connect as the user. Browsers refuse ws:// from HTTPS pages as mixed content, so code that asks for it is also broken there; it works where the site is also served over HTTP. Certain when the socket answered over ws://; tentative when only the code names a ws:// URL.

## How to fix it

Use wss:// for every WebSocket: build its URL from the page's own scheme, or write wss:// in full. Serve the socket only over TLS: don't accept WebSocket upgrades on the plain-HTTP port, which should only redirect to HTTPS.

## How yawast finds it

The [`http.websocket`](/checks/#http.websocket) check (Cross-site WebSocket hijacking): Finds the site's WebSockets (opened by pages in the browser, in scripts, and at usual paths) and opens each from other origins (random, null, look-alikes, subdomains, http://), with and without the browser's cookies, to find sockets another site's page can use as its visitor; and, on HTTPS sites, sockets that also open, or that the site's code opens, over unencrypted ws://. Sockets the site's pages open with a credential of their own (a token in the URL, the subprotocol, or the first message) are opened again without it and with a made-up one; credentials in socket URLs, and secret fields in what socket servers send, are reported. It runs at the safe level.

## References

- [OWASP ASVS 5.0 - V4.4.1](https://github.com/OWASP/ASVS/blob/v5.0.0/5.0/en/0x13-V4-API-and-Web-Service.md)
- [OWASP WebSocket Security Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/WebSocket_Security_Cheat_Sheet.html)
- [CWE-319](https://cwe.mitre.org/data/definitions/319.html)

## Related findings

- [WebSocket Accepts a Made-up Credential](/rules/auth.websocket.fake-credential/) (`auth.websocket.fake-credential`)
- [WebSocket Answers Without Its Credential](/rules/auth.websocket.unauthenticated/) (`auth.websocket.unauthenticated`)
- [Cross-Site WebSocket Hijacking](/rules/http.websocket.cswsh/) (`http.websocket.cswsh`)
- [Cross-Site WebSocket Hijacking From the Site's Subdomains](/rules/http.websocket.cswsh-same-site/) (`http.websocket.cswsh-same-site`)
- [WebSocket Accepts Any Origin](/rules/http.websocket.origin-not-checked/) (`http.websocket.origin-not-checked`)
- [Secret Fields in WebSocket Messages](/rules/http.websocket.secret-field/) (`http.websocket.secret-field`)
- [Credential in a WebSocket URL](/rules/http.websocket.token-in-url/) (`http.websocket.token-in-url`)

[All rules](/rules/) · [Suppressing a finding](/ci/#accepting-findings-ignore-rules)
{% endraw %}
