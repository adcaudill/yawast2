// CORS configured with the cors package (2.8.5), the usual ways, right and
// wrong, for a site at localhost (stand-in for example.com).
const express = require("express");
const cors = require("cors");
const app = express();

const configs = {
  // origin: true reflects every origin.
  reflect: { origin: true },
  // "null" in the list: sandboxed iframes send it.
  null: { origin: ["null", "https://app.localhost"] },
  // An unanchored, unescaped regular expression: https://evillocalhost
  // matches (and so does any subdomain).
  suffix: { origin: /localhost(:\d+)?$/ },
  // A hand-written check with startsWith: https://localhost.evil.net passes.
  prefix: { origin: (o, cb) => cb(null, !!o && o.startsWith("https://localhost")) },
  // Every subdomain, anchored.
  subdomains: { origin: /^https:\/\/([a-z0-9-]+\.)*localhost(:\d+)?$/ },
  // The scheme left optional: http://localhost is trusted.
  "any-scheme": { origin: /^https?:\/\/localhost(:\d+)?$/ },
  // The name must not be followed by a dot or a word character (to stop
  // localhost.evil.net and localhostevil): a character Safari accepts in
  // host names, such as a backtick, passes.
  boundary: { origin: /^https?:\/\/localhost(:\d+)?(?![.\w:-])/ },
  // The name must not be followed by a dot: "_", which every browser
  // accepts in host names, passes.
  "not-a-dot": { origin: /^https?:\/\/localhost(:\d+)?(?!\.)/ },
  // Exact origins: safe.
  exact: { origin: ["https://app.localhost", "https://localhost"] },
};

const links = [];
for (const [name, cfg] of Object.entries(configs)) {
  app.get("/" + name, cors({ ...cfg, credentials: true }), (req, res) => res.json({ user: "guest", config: name }));
  links.push(`<li><a href="/${name}">${name}</a></li>`);
}
// Reflects every origin, but without credentials: no more than a wildcard.
app.get("/no-credentials", cors({ origin: true }), (req, res) => res.json({ public: true }));
links.push(`<li><a href="/no-credentials">no-credentials</a></li>`);

app.get("/", (req, res) => res.send(`<html><body><h1>Express cors</h1><ul>${links.join("")}</ul></body></html>`));
app.listen(8000);
