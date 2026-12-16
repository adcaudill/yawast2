---
layout: doc
title: "Cross-Site WebSocket Hijacking"
permalink: /rules/http.websocket.cswsh/
section: reference
rule: http.websocket.cswsh
description: "The WebSocket accepts a handshake from another site's page, and knows who is connecting only by the cookies the browser sends with it."
---
<!-- Generated from the rule catalog by scripts/update-site-data.sh; edit internal/rules/catalog instead. -->
{% raw %}
<p class="rule-meta"><code>http.websocket.cswsh</code> <span class="badge sev-high">high</span> <a class="badge" href="https://cwe.mitre.org/data/definitions/1385.html">CWE-1385</a> <a class="badge" href="https://cwe.mitre.org/data/definitions/346.html">CWE-346</a></p>

## What it means

The WebSocket accepts a handshake from another site's page, and knows who is connecting only by the cookies the browser sends with it. A page on any site, or one registered to look like this one, can open it as a signed-in visitor and read and send whatever the visitor's connection can: messages, account data, actions. Unlike an ordinary cross-site request, the attacker's page reads the answers too. yawast opened the socket from a foreign origin with the browser's cookies, got the same conversation the site's own pages get, and a different one without the cookies.

## Impact

Any website a signed-in user visits can open your WebSocket as that user, then read everything it sends them (messages, account data, live updates) and send anything they could, because the socket trusts the browser's cookies and doesn't check which site's page is connecting.

## How it works

A WebSocket handshake is an ordinary GET request that browsers send from
any page, to any site, with that site's cookies, and the same-origin
policy doesn't apply to the connection that follows: the page that opened
it reads every message. The only thing that tells the server which site's
page is connecting is the `Origin` header, which a page can't forge.

yawast finds the site's WebSockets (those its pages open in the browser,
those in its scripts, including socket.io, SignalR, ActionCable, Phoenix,
SockJS, STOMP, and GraphQL subscription clients, and a few usual paths),
opens each as the site's own page would, with the browser's cookies and
the framework's first message, and then from other origins: a random one,
`null`, look-alikes of the site's name, a subdomain, and `http://`. An
origin is accepted when its conversation matches the site's own, so a
server that switches protocols and then closes the connection, or answers
with an error, isn't reported. It's hijacking when the socket depends on
the cookies: from the same origin without them, the answer differs. The
evidence names the cookies it depends on and their SameSite attribute.

## How to fix it

Check `Origin` against the site's own origins, exactly, before switching
protocols, and refuse others with 403:

```javascript
// ws (Node)
const wss = new WebSocketServer({
  noServer: true,
  verifyClient: ({ origin }) => origin === "https://app.example.com",
});

// Socket.IO: the cors option doesn't apply to WebSockets
const io = new Server(server, {
  allowRequest: (req, cb) => cb(null, req.headers.origin === "https://app.example.com"),
});
```

```python
# Django Channels
application = ProtocolTypeRouter({
    "websocket": AllowedHostsOriginValidator(AuthMiddlewareStack(URLRouter(routes))),
})
```

```go
// gorilla/websocket: the zero Upgrader checks the origin; don't replace
// CheckOrigin with one that returns true.
var upgrader = websocket.Upgrader{}
```

```java
// Spring: the default allows the same origin only; name others exactly
registry.addEndpoint("/stomp").setAllowedOrigins("https://app.example.com");
```

```csharp
// ASP.NET Core SignalR: CORS applies only to negotiate
var ws = new WebSocketOptions();
ws.AllowedOrigins.Add("https://app.example.com");
app.UseWebSockets(ws);
```

```ruby
# Rails ActionCable: keep the default, or list origins exactly
config.action_cable.allowed_request_origins = ["https://app.example.com"]
# and don't set disable_request_forgery_protection
```

Better still, don't let cookies alone authenticate a socket: have the page
send a token (the CSRF token, or a short-lived ticket from an
authenticated request) in the first message, and close the connection
without it. Session cookies with `SameSite=Lax` or `Strict` keep other
sites' pages from sending them, but not the site's own subdomains.

## How yawast finds it

The [`http.websocket`](/checks/#http.websocket) check (Cross-site WebSocket hijacking): Finds the site's WebSockets (opened by pages in the browser, in scripts, and at usual paths) and opens each from other origins (random, null, look-alikes, subdomains, http://), with and without the browser's cookies, to find sockets another site's page can use as its visitor; and, on HTTPS sites, sockets that also open, or that the site's code opens, over unencrypted ws://. Sockets the site's pages open with a credential of their own (a token in the URL, the subprotocol, or the first message) are opened again without it and with a made-up one; credentials in socket URLs, and secret fields in what socket servers send, are reported. It runs at the safe level.

## References

- [PortSwigger - Cross-site WebSocket hijacking](https://portswigger.net/web-security/websockets/cross-site-websocket-hijacking)
- [RFC 6455, section 10.2 - Origin considerations](https://www.rfc-editor.org/rfc/rfc6455#section-10.2)
- [OWASP WebSocket Security Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/WebSocket_Security_Cheat_Sheet.html)
- [CWE-1385](https://cwe.mitre.org/data/definitions/1385.html)
- [CWE-346](https://cwe.mitre.org/data/definitions/346.html)

## Related findings

- [WebSocket Accepts a Made-up Credential](/rules/auth.websocket.fake-credential/) (`auth.websocket.fake-credential`)
- [WebSocket Answers Without Its Credential](/rules/auth.websocket.unauthenticated/) (`auth.websocket.unauthenticated`)
- [Cross-Site WebSocket Hijacking From the Site's Subdomains](/rules/http.websocket.cswsh-same-site/) (`http.websocket.cswsh-same-site`)
- [WebSocket Accepts Any Origin](/rules/http.websocket.origin-not-checked/) (`http.websocket.origin-not-checked`)
- [Secret Fields in WebSocket Messages](/rules/http.websocket.secret-field/) (`http.websocket.secret-field`)
- [Credential in a WebSocket URL](/rules/http.websocket.token-in-url/) (`http.websocket.token-in-url`)
- [WebSocket Over Unencrypted ws://](/rules/http.websocket.unencrypted/) (`http.websocket.unencrypted`)

[All rules](/rules/) · [Suppressing a finding](/ci/#accepting-findings-ignore-rules)
{% endraw %}
