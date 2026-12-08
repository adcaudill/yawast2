# WebSocket lab

WebSockets on real frameworks, for validating `http.websocket`
(cross-site WebSocket hijacking). Each service's page sets a session
cookie the way the framework does, and its socket knows the visitor by it:
with the cookie the socket greets the visitor, and without it the
framework refuses the connection (a 401 or 403 handshake, socket.io's
`connect_error`, STOMP's `ERROR`, ActionCable's `disconnect`). Each
framework is set up twice: as tutorials and answers about "origin not
allowed" leave it, and with the framework's own origin check.

| Service | Port | Socket | Origin check |
|---|---|---|---|
| node-ws | 8531 | `/open/ws` | none (ws without `verifyClient`) |
| | | `/checked/ws` | `verifyClient` comparing `Origin` with the site's |
| socketio | 8532 | `/socket.io/` | only Socket.IO's `cors: { origin: <the site>, credentials: true }` option |
| | | `/safe/socket.io/` | `allowRequest` comparing `Origin` with the site's |
| django | 8533 | `/ws/open/` | none (Channels' `SessionMiddlewareStack` alone) |
| | | `/ws/checked/` | `AllowedHostsOriginValidator` |
| gorilla | 8534 | `/open/ws` | `CheckOrigin` returning true |
| | | `/checked/ws` | gorilla's default `Upgrader` |
| spring | 8535 | `/open/stomp` | STOMP with `setAllowedOriginPatterns("*")` |
| | | `/checked/stomp` | Spring's default (same origin) |
| signalr | 8536 | `/hubs/chat` | none (SignalR's default; hub `[Authorize]`, cookie authentication) |
| signalr-safe | 8537 | `/hubs/chat` | `UseWebSockets` with `AllowedOrigins` |
| actioncable | 8538 | `/cable` | `disable_request_forgery_protection = true` |
| actioncable-safe | 8539 | `/cable` | Rails' production default (`allow_same_origin_as_host`) |

The session cookies are each framework's default: express-session's
`connect.sid`, gorilla's page's `sid`, and Spring's `JSESSIONID` have no
SameSite; Django's `sessionid`, ASP.NET Core's `.AspNetCore.Cookies`, and
Rails' cookies are `SameSite=Lax`.

## Running it

```sh
docker compose -f test/labs/websocket/compose.yaml up -d --build
python3 test/labs/websocket/probe.py "$(which yawast)"
docker compose -f test/labs/websocket/compose.yaml down
```

`probe.py` scans each service (`recon.root`, `discovery.crawl`,
`http.websocket`) and compares, for each socket, the finding (its rule,
the origin accepted, and the cookies the socket depends on) or the
observation's verdict with [expected.json](expected.json).

## What it showed

| Service | Socket | Found |
|---|---|---|
| node-ws | `/open/ws` | `http.websocket.cswsh`: any origin, `connect.sid` |
| socketio | `/socket.io/` | `http.websocket.cswsh`: any origin, `connect.sid` |
| django | `/ws/open/` | `http.websocket.cswsh-same-site`: any origin, `sessionid` (Lax) |
| gorilla | `/open/ws` | `http.websocket.cswsh`: any origin, `sid` |
| spring | `/open/stomp` | `http.websocket.cswsh`: any origin, `JSESSIONID` |
| signalr | `/hubs/chat` | `http.websocket.cswsh-same-site`: any origin, `.AspNetCore.Cookies` (Lax) |
| actioncable | `/cable` | `http.websocket.cswsh-same-site`: any origin, `visitor` (Lax) |
| every checked twin | | "checks the origin" (a `websocket` observation) |

- Socket.IO's `cors` option doesn't protect the WebSocket transport: it
  sets the CORS headers of the HTTP long-polling requests, and a WebSocket
  handshake from any origin is accepted, with the session. Only
  `allowRequest` (or a middleware checking the origin) refuses it.
- SignalR checks no origin for WebSockets: its CORS policy applies to
  `negotiate`, which a WebSocket client skips. `UseWebSockets` with
  `AllowedOrigins` refuses others with 403.
- Each framework's refusal without the cookie is a different answer from
  the site's own conversation: the handshake's status (ws, gorilla,
  Channels, SignalR), socket.io's `44{"message":"unauthorized"}` after its
  namespace connect (`40`), STOMP's `ERROR` frame after `CONNECT`, or
  ActionCable's `disconnect` message. yawast sends each framework's first
  message (none of them changes anything) and compares the answers.
- The sockets of the ws, gorilla, Channels, and Spring pages are found by
  loading the pages in the browser: the Channels page builds its socket's
  path from a list (`"/ws/" + room + "/"`), which nothing but running it
  shows. Without a browser, the ws, gorilla, and Spring sockets are still
  found from their scripts (path-like literals of a script that opens
  WebSockets, and the STOMP broker URL), and the report notes the pages it
  couldn't load. The socket.io, SignalR, and ActionCable sockets are found
  from their clients' calls (`io()`, `withUrl`, `createConsumer`).
- With many cookies (the site's pages set them all), the cookies a socket
  depends on are found by halving the set, then one at a time; the
  evidence is the handshake with those alone.
