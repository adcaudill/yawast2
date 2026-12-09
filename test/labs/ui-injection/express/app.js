const express = require("express");
const app = express();
app.set("view engine", "ejs");

// The usual check: http(s) or a path (javascript: refused).
const webURL = (v, def) => (/^https?:\/\//i.test(v || "") || (v || "").startsWith("/") ? v : def);

app.get("/", (req, res) => res.render("index"));
app.get("/theme", (req, res) => res.render("theme", { accent: req.query.accent || "teal" }));
app.get("/banner", (req, res) => res.render("banner", { bg: req.query.bg || "white" }));
app.get("/print", (req, res) => res.render("print", { sheet: req.query.stylesheet || "/static/print.css" }));
app.get("/story", (req, res) => res.render("story", { back: webURL(req.query.back, "/") }));
app.all("/signin", (req, res) => res.render("signin", { action: webURL(req.query.continue, "/signin") }));
app.get("/handbook/", (req, res) => res.render("handbook", { base: webURL(req.query.base, "/handbook/") }));
app.get("/handbook/js/handbook.js", (req, res) => res.type("text/javascript").send("document.title = 'Handbook';"));
app.listen(3000);
