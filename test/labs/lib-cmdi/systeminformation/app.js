// An Express status page that reports whether a service the request names
// is running, with systeminformation's services(). Before 5.3.1 its
// sanitizing walked the name by index, so an array (?name[]=..., as
// Express's query parser makes) reached the shell command as given
// (CVE-2021-21315).
const express = require("express");
const si = require("systeminformation");
const app = express();
app.get("/", (req, res) => res.send('<html><body><a href="/service?name=nginx">Service status</a></body></html>'));
app.get("/service", async (req, res) => {
  const list = await si.services(req.query.name || "nginx");
  res.send(`<html><body>${list.map((s) => `${s.name}: ${s.running ? "running" : "stopped"}`).join("<br>")}</body></html>`);
});
app.listen(3000);
