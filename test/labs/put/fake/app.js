// Servers that answer PUT as if it worked, but store nothing.
const express = require("express");
const app = express();
app.use(express.text({ type: "*/*" }));
const page = '<html><body><h1>App</h1><a href="/assets/app.txt">app</a></body></html>';
if (process.env.MODE === "echo") {
  // PUT echoes the body back (an API that returns what it was sent).
  app.put("*", (req, res) => res.status(200).type("text").send(req.body));
  app.get("/", (req, res) => res.send(page));
  app.get("/assets/app.txt", (req, res) => res.type("text").send("app"));
} else {
  // PUT says Created; every GET gets the single-page app's index.
  app.put("*", (req, res) => res.status(201).end());
  app.get("*", (req, res) => res.send(page));
}
app.listen(8000);
