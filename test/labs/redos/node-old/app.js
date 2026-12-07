// Express 4.15.4 with its fresh 0.5.0, which splits If-None-Match with
// / *, */ (CVE-2017-16119; fixed in fresh 0.5.2, Express 4.15.5). res.send
// sets an ETag and asks fresh whether the client's copy is current, on
// every GET. Node 8.11 accepts headers up to 80 KB (8.14 cut it to 8 KB).
const express = require("express");
const app = express();
app.get("/", (req, res) => res.send(`<!doctype html><title>ReDoS lab: Express 4.15.4</title>
<h1>Express 4.15.4</h1><p><a href="/about">About</a></p>`));
app.get("/about", (req, res) => res.send("<!doctype html><title>About</title><p>A page with an ETag.</p>"));
app.listen(8000);
