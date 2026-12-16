// A small Express API that deep-merges a JSON body into a stored profile
// with lodash's merge. lodash before 4.17.5 follows "__proto__" while it
// merges (CVE-2018-3721), so the body reaches Object.prototype; 4.17.21
// skips it. With CORS=1 it uses the cors middleware, with its defaults.
// The JSON pages are compact (Express's "json spaces" is unset).
const express = require("express");
const _ = require("lodash");

const app = express();
if (process.env.CORS === "1") app.use(require("cors")());
app.use(express.json());
const profile = { name: "Lab User", theme: "light" };

app.get("/", (req, res) => res.send('<html><body><h1>Profile API</h1><a href="/openapi.json">API</a></body></html>'));
app.get("/api/status", (req, res) => res.json({ status: "ok", lodash: _.VERSION }));
app.get("/api/profile", (req, res) => res.json(profile));
app.post("/api/profile", (req, res) => {
  _.merge(profile, req.body);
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
