// An Express app that renders a page with the query string as its data
// (res.render(view, req.query)), as many do to fill a template: Express
// passes the data on as the engine's options too, so settings[view
// options] in the query reaches EJS (CVE-2022-29078) and pretty reaches
// Pug (CVE-2021-21353).
const express = require("express");
const app = express();
app.set("views", __dirname + "/views");
app.get("/", (req, res) => res.send('<html><body><a href="/ejs?name=visitor">Greeting</a> <a href="/pug?name=visitor">Card</a></body></html>'));
app.get("/ejs", (req, res) => res.render("greet.ejs", req.query));
app.get("/pug", (req, res) => res.render("card.pug", req.query));
app.listen(3000);
