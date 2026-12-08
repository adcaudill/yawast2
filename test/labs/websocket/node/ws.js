// ws (the most used Node WebSocket server) behind Express, with
// express-session: the visitor is known by the connect.sid cookie, as the
// ws README's session example does it.
//   /open/ws     no verifyClient: any origin (vulnerable)
//   /checked/ws  verifyClient compares Origin with the site's own (401 otherwise)
const crypto = require("crypto");
const http = require("http");
const express = require("express");
const session = require("express-session");
const { WebSocketServer } = require("ws");

const app = express();
const sessions = session({ secret: "websocket-lab", resave: false, saveUninitialized: false });
app.use(sessions);
app.get("/", (req, res) => {
  req.session.visitor ||= "visitor-" + crypto.randomBytes(3).toString("hex");
  res.send(`<!doctype html><title>Chat</title><h1>Chat</h1><ul id="log"></ul>
<script>
const proto = location.protocol === "https:" ? "wss://" : "ws://";
for (const path of ["/open/ws", "/checked/ws"]) {
  const ws = new WebSocket(proto + location.host + path);
  ws.onmessage = (e) => { const li = document.createElement("li"); li.textContent = path + ": " + e.data; log.appendChild(li); };
}
</script>`);
});

const open = new WebSocketServer({ noServer: true });
const checked = new WebSocketServer({
  noServer: true,
  verifyClient: ({ origin, req }) => origin === `http://${req.headers.host}`,
});
const server = http.createServer(app);
server.on("upgrade", (req, socket, head) => {
  const path = new URL(req.url, "http://x").pathname;
  const wss = { "/open/ws": open, "/checked/ws": checked }[path];
  if (!wss) return socket.destroy();
  sessions(req, {}, () => {
    if (!req.session || !req.session.visitor) {
      socket.write("HTTP/1.1 401 Unauthorized\r\n\r\n");
      return socket.destroy();
    }
    wss.handleUpgrade(req, socket, head, (ws) => {
      ws.send(JSON.stringify({ type: "hello", visitor: req.session.visitor, unread: 2 }));
    });
  });
});
server.listen(8080);
