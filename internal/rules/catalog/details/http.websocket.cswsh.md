---
impact: >-
  Any website a signed-in user visits can open your WebSocket as that user,
  then read everything it sends them (messages, account data, live updates)
  and send anything they could, because the socket trusts the browser's
  cookies and doesn't check which site's page is connecting.
---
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
