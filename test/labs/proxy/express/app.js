// Express with its defaults: X-Powered-By, and "Cannot GET" for missing routes.
const express = require("express");
const app = express();
app.get("/", (req, res) => res.send("<!doctype html><title>Shop</title><h1>Shop</h1>"));
app.listen(8080);
