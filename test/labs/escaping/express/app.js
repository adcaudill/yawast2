const express = require("express");
const app = express();
app.set("view engine", "ejs");
const pages = ["onclick", "unquoted", "attr"];
app.get("/", (req, res) => res.send(pages.map((p) => `<a href="/${p}?q=x">${p}</a>`).join(" ")));
app.get("/:page", (req, res) => (pages.includes(req.params.page) ? res.render(req.params.page, { q: req.query.q || "" }) : res.sendStatus(404)));
app.listen(3000);
