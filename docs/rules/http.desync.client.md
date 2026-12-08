---
layout: doc
title: "Client-Side Desync"
permalink: /rules/http.desync.client/
section: reference
rule: http.desync.client
description: "The server answers a request without reading its body, and then reads the body as the next request on the connection."
---
<!-- Generated from the rule catalog by scripts/update-site-data.sh; edit internal/rules/catalog instead. -->
{% raw %}
<p class="rule-meta"><code>http.desync.client</code> <span class="badge sev-high">high</span> <a class="badge" href="https://cwe.mitre.org/data/definitions/444.html">CWE-444</a></p>

## What it means

The server answers a request without reading its body, and then reads the body as the next request on the connection. A page on any site can make a visitor's browser send such a request, with a request of the attacker's choosing as its body, and the visitor's next request on that connection (with its cookies) gets the answer to the attacker's: stored XSS, stealing the request, or a redirect to the attacker's site. yawast confirmed it at --level dangerous: a GET sent after the request on the same connection got the answer to the GET in its body.

## How to fix it

Read (or discard) every request's body before answering, or close the connection after answering without it, on every endpoint, including static files, redirects, and errors the server generates itself. Upgrade the server or front end that answers this endpoint.

## How yawast finds it

The [`http.desync.confirm`](/checks/#http.desync.confirm) check (Desync confirmation (client-side and pause-based)): At --level dangerous: sends a GET of a random path as the body of requests the server answered without reading their body, and a GET of the target after it on the same connection, and reports servers that answer the follow-up with the random path's response (client-side and pause-based desync). It runs at the  level.

## References

- [PortSwigger Research - Browser-Powered Desync Attacks](https://portswigger.net/research/browser-powered-desync-attacks)
- [PortSwigger - Client-side desync](https://portswigger.net/web-security/request-smuggling/browser/client-side-desync)
- [CWE-444](https://cwe.mitre.org/data/definitions/444.html)

## Related findings

- [Pause-Based Desync](/rules/http.desync.pause/) (`http.desync.pause`)

[All rules](/rules/) · [Suppressing a finding](/ci/#accepting-findings-ignore-rules)
{% endraw %}
