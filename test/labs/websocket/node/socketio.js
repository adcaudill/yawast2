// Socket.IO 4 with express-session (io.engine.use), and a middleware that
// refuses connections without a session.
//   /socket.io/       cors: { origin: <the site>, credentials: true }, as
//                     Socket.IO's documentation configures CORS
//   /safe/socket.io/  allowRequest compares Origin with the site's own
const crypto = require("crypto");
const http = require("http");
const express = require("express");
const session = require("express-session");
const { Server } = require("socket.io");

const SITE = process.env.SITE || "http://127.0.0.1:8532";
const app = express();
const sessions = session({ secret: "websocket-lab", resave: false, saveUninitialized: false });
app.use(sessions);
app.get("/", (req, res) => {
  req.session.visitor ||= "visitor-" + crypto.randomBytes(3).toString("hex");
  res.send(`<!doctype html><title>Live</title><h1>Live</h1>
<script src="/socket.io/socket.io.js"></script>
<script>
const live = io();
const safe = io({ path: "/safe/socket.io" });
live.on("hello", (m) => console.log("live", m));
safe.on("hello", (m) => console.log("safe", m));
</script>`);
});
const server = http.createServer(app);

function setup(io) {
  io.engine.use(sessions);
  io.use((socket, next) => {
    const s = socket.request.session;
    if (!s || !s.visitor) return next(new Error("unauthorized"));
    next();
  });
  io.on("connection", (socket) => socket.emit("hello", { visitor: socket.request.session.visitor }));
}
setup(new Server(server, { cors: { origin: SITE, credentials: true } }));
setup(new Server(server, {
  path: "/safe/socket.io",
  allowRequest: (req, cb) => cb(null, req.headers.origin === SITE),
}));
server.listen(8080);
