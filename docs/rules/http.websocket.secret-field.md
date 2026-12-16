---
layout: doc
title: "Secret Fields in WebSocket Messages"
permalink: /rules/http.websocket.secret-field/
section: reference
rule: http.websocket.secret-field
description: "A message a WebSocket's server sent has fields holding secrets: password hashes, salts, MFA or signing secrets, private keys."
---
<!-- Generated from the rule catalog by scripts/update-site-data.sh; edit internal/rules/catalog instead. -->
{% raw %}
<p class="rule-meta"><code>http.websocket.secret-field</code> <span class="badge sev-medium">medium</span> <a class="badge" href="https://cwe.mitre.org/data/definitions/200.html">CWE-200</a> <a class="badge" href="https://cwe.mitre.org/data/definitions/213.html">CWE-213</a></p>

## What it means

A message a WebSocket's server sent has fields holding secrets: password hashes, salts, MFA or signing secrets, private keys. Socket handlers often send whole records (a user object on join, every change to a table), and everything sent reaches the page, where anyone connected reads it.

## How to fix it

Send each event as an explicit list of the fields the page needs, not the stored object; never put credentials or their hashes in messages.

## How yawast finds it

The [`http.websocket`](/checks/#http.websocket) check (Cross-site WebSocket hijacking): Finds the site's WebSockets (opened by pages in the browser, in scripts, and at usual paths) and opens each from other origins (random, null, look-alikes, subdomains, http://), with and without the browser's cookies, to find sockets another site's page can use as its visitor; and, on HTTPS sites, sockets that also open, or that the site's code opens, over unencrypted ws://. Sockets the site's pages open with a credential of their own (a token in the URL, the subprotocol, or the first message) are opened again without it and with a made-up one; credentials in socket URLs, and secret fields in what socket servers send, are reported. It runs at the safe level.

## References

- [OWASP - WebSocket Security Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/WebSocket_Security_Cheat_Sheet.html)
- [CWE-200](https://cwe.mitre.org/data/definitions/200.html)
- [CWE-213](https://cwe.mitre.org/data/definitions/213.html)

## Related findings

- [WebSocket Accepts a Made-up Credential](/rules/auth.websocket.fake-credential/) (`auth.websocket.fake-credential`)
- [WebSocket Answers Without Its Credential](/rules/auth.websocket.unauthenticated/) (`auth.websocket.unauthenticated`)
- [Cross-Site WebSocket Hijacking](/rules/http.websocket.cswsh/) (`http.websocket.cswsh`)
- [Cross-Site WebSocket Hijacking From the Site's Subdomains](/rules/http.websocket.cswsh-same-site/) (`http.websocket.cswsh-same-site`)
- [WebSocket Accepts Any Origin](/rules/http.websocket.origin-not-checked/) (`http.websocket.origin-not-checked`)
- [Credential in a WebSocket URL](/rules/http.websocket.token-in-url/) (`http.websocket.token-in-url`)
- [WebSocket Over Unencrypted ws://](/rules/http.websocket.unencrypted/) (`http.websocket.unencrypted`)

[All rules](/rules/) · [Suppressing a finding](/ci/#accepting-findings-ignore-rules)
{% endraw %}
