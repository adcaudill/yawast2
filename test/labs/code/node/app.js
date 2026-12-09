const express = require("express");
const vm = require("vm");
const app = express();
const esc = (s) => String(s).replace(/[&<>"']/g, (c) => "&#" + c.charCodeAt(0) + ";");

app.get("/", (req, res) => res.send('<html><body><ul><li><a href="/calc?expr=6*7">Calculator</a></li><li><a href="/greet?name=friend">Greeting</a></li><li><a href="/label?name=friend">Label</a></li><li><a href="/errors?name=friend">Save</a></li><li><a href="/blind?name=friend">Track</a></li><li><a href="/silent?name=friend">Log</a></li><li><a href="/safe?name=friend">Safe</a></li></ul></body></html>'));
app.get("/calc", (req, res) => res.send("<p>Result: " + eval(req.query.expr || "0") + "</p>"));
app.get("/greet", (req, res) => res.send("<p>" + eval("'Hello, " + (req.query.name || "") + "'") + "</p>"));
app.get("/label", (req, res) => res.send("<p>" + eval('"Label: ' + (req.query.name || "") + '"') + "</p>"));
// Thrown errors reach Express's default handler, which shows the stack
// outside production.
app.get("/errors", (req, res) => {
  vm.runInNewContext("saved = '" + (req.query.name || "") + "'");
  res.send("<p>Saved.</p>");
});
app.get("/blind", (req, res) => {
  try {
    vm.runInNewContext("event = '" + (req.query.name || "") + "'");
    res.send("<p>Thanks.</p>");
  } catch (e) {
    res.status(500).send("<p>Something went wrong.</p>");
  }
});
app.get("/silent", (req, res) => {
  try {
    vm.runInNewContext("entry = '" + (req.query.name || "") + "'");
  } catch (e) {}
  res.send("<p>Logged.</p>");
});
app.get("/safe", (req, res) => res.send("<p>Hello, " + esc(req.query.name || "") + "</p>"));
app.listen(3000);
