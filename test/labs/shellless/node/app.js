// A small Express app with the classic mistakes, on Chainguard's
// node:latest-slim image, which has no shell and eight programs.
//   /ping?host=   a shell command built from input (child_process.exec)
//   /calc?expr=   eval() of input (code injection)
// Errors come back as JSON of the error object, as debug-friendly APIs do.
const express = require("express");
const { exec } = require("child_process");
const app = express();

app.get("/", (req, res) =>
  res.send('<!doctype html><title>Tools</title><h1>Network tools</h1>' +
    '<form action="/ping"><input name="host" value="127.0.0.1"><button>Ping</button></form>' +
    '<form action="/calc"><input name="expr" value="2+2"><button>Calculate</button></form>'));

app.get("/ping", (req, res) => {
  exec("ping -c 1 " + (req.query.host || "127.0.0.1"), { timeout: 10000 }, (err, stdout, stderr) => {
    if (err) return res.status(500).json({ error: err.message, ...err });
    res.type("text").send(stdout + stderr);
  });
});

app.get("/calc", (req, res) => {
  try {
    res.send("<p>Result: " + String(eval(req.query.expr || "2+2")) + "</p>"); // the lab's flaw
  } catch (e) {
    res.status(400).send("<p>error: " + e.message + "</p>");
  }
});

app.listen(3000);
