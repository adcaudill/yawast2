// A profile cookie read with node-serialize 0.0.4's unserialize (the flaw,
// CVE-2017-5941), and the same with JSON.parse (/safe/).
const express = require("express");
const cookieParser = require("cookie-parser");
const serialize = require("node-serialize");
const app = express();
app.use(cookieParser());
const page = (n) => `<html><body><h1>Profile</h1><p>Hello, ${String(n).replace(/</g, "&lt;")}!</p><a href="/safe/">safe</a></body></html>`;
function handler(name, decode, path) {
  return (req, res) => {
    const raw = req.cookies[name];
    if (!raw) {
      res.cookie(name, Buffer.from(serialize.serialize({ username: "alice", plan: "free" })).toString("base64"), { path });
      return res.send(page("alice"));
    }
    try { res.send(page(decode(Buffer.from(raw, "base64").toString()).username)); }
    catch (e) { res.status(500).send("Something went wrong"); }
  };
}
app.get("/", handler("profile", (s) => serialize.unserialize(s), "/"));
app.get("/safe/", handler("profile_safe", (s) => JSON.parse(s), "/safe/"));
app.listen(8000);
