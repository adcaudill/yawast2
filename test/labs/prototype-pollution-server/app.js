// A small Express API that deep-merges a JSON body into a stored profile
// with lodash's merge. lodash before 4.17.5 follows "__proto__" while it
// merges (CVE-2018-3721), so the body reaches Object.prototype; 4.17.21
// skips it. MERGE picks another library's merge instead (deep-extend, hoek,
// merge, extend, merge-deep, assign-deep, just-extend, node.extend,
// defaults-deep, merge-options, lodash.merge, lodash.mergewith,
// lodash.defaultsdeep, deap, extend2, deeply, nested-object-assign), each installed at the release the service names.
// With CORS=1 it uses the cors middleware, with its defaults. The JSON
// pages are compact (Express's "json spaces" is unset).
const express = require("express");
const _ = require("lodash");

const app = express();
if (process.env.CORS === "1") app.use(require("cors")());
app.use(express.json());
const profile = { name: "Lab User", theme: "light" };

app.get("/", (req, res) => res.send('<html><body><h1>Profile API</h1><a href="/openapi.json">API</a></body></html>'));
app.get("/api/status", (req, res) => res.json({ status: "ok", lodash: _.VERSION }));
app.get("/api/profile", (req, res) => res.json(profile));
const merges = {
  lodash: (a, b) => _.merge(a, b),
  "deep-extend": (a, b) => require("deep-extend")(a, b),
  hoek: (a, b) => require("hoek").merge(a, b),
  merge: (a, b) => require("merge").recursive(a, b),
  extend: (a, b) => require("extend")(true, a, b),
  "merge-deep": (a, b) => Object.assign(a, require("merge-deep")(a, b)),
  "assign-deep": (a, b) => require("assign-deep")(a, b),
  "just-extend": (a, b) => require("just-extend")(true, a, b),
  "node.extend": (a, b) => require("node.extend")(true, a, b),
  "defaults-deep": (a, b) => require("defaults-deep")(a, b),
  "merge-options": (a, b) => Object.assign(a, require("merge-options")(a, b)),
  "lodash.merge": (a, b) => require("lodash.merge")(a, b),
  "lodash.mergewith": (a, b) => require("lodash.mergewith")(a, b, () => undefined),
  "lodash.defaultsdeep": (a, b) => require("lodash.defaultsdeep")(a, b),
  deap: (a, b) => require("deap")(a, b),
  extend2: (a, b) => require("extend2")(true, a, b),
  deeply: (a, b) => Object.assign(a, require("deeply")(a, b)),
  "nested-object-assign": (a, b) => require("nested-object-assign")(a, b),
};
const merge = merges[process.env.MERGE || "lodash"];
app.post("/api/profile", (req, res) => {
  merge(profile, req.body);
  res.json(profile);
});
app.get("/openapi.json", (req, res) =>
  res.json({
    openapi: "3.0.3",
    info: { title: "Profile API", version: "1.0" },
    paths: {
      "/api/status": { get: { summary: "Service status", responses: { 200: { description: "ok" } } } },
      "/api/profile": {
        get: { summary: "Get the profile", responses: { 200: { description: "ok" } } },
        post: {
          summary: "Update the profile",
          requestBody: {
            content: {
              "application/json": {
                schema: { type: "object", properties: { name: { type: "string", example: "Lab User" }, theme: { type: "string", example: "dark" } } },
              },
            },
          },
          responses: { 200: { description: "ok" } },
        },
      },
    },
  }),
);

app.listen(80);
