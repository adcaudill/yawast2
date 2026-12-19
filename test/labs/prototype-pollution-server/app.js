// A small Express API that deep-merges a JSON body into a stored profile
// with lodash's merge. lodash before 4.17.5 follows "__proto__" while it
// merges (CVE-2018-3721), so the body reaches Object.prototype; 4.17.21
// skips it. MERGE picks another library's merge instead (deep-extend, hoek,
// merge, extend, merge-deep, assign-deep, just-extend, node.extend,
// defaults-deep, merge-options, lodash.merge, lodash.mergewith,
// lodash.defaultsdeep, deap, extend2, deeply, nested-object-assign), each installed at the release the service names.
// With SETTER set (dot-prop, set-value, object-path's withInheritedProps,
// dset, lodash's set, mpath, property-expr, convict, undefsafe; JSON
// Pointers with jsonpointer and json-pointer) it also has
// POST /api/settings, {"path": "theme.color", "value": "dark"}, setting a
// value at a path in its settings with that library, as settings pages
// that save one field at a time do.
// With UNFLATTEN set (flat, dot-object) it has POST /api/preferences, a body
// of dotted keys ({"theme.color": "dark"}) made nested with that library.
// With PATCH=1 it has PATCH /api/settings, a JSON Patch (RFC 6902) applied
// with fast-json-patch.
// With UPLOAD=1 it parses multipart forms with express-fileupload, nested
// field names on (parseNested), and its home page has an avatar form.
// With CORS=1 it uses the cors middleware, with its defaults. The JSON
// pages are compact (Express's "json spaces" is unset).
const express = require("express");
const _ = require("lodash");

const app = express();
if (process.env.CORS === "1") app.use(require("cors")());
app.use(express.json());
if (process.env.UPLOAD === "1") app.use(require("express-fileupload")({ parseNested: true }));
const profile = { name: "Lab User", theme: "light" };

const avatarForm =
  process.env.UPLOAD === "1"
    ? '<form method="post" action="/api/avatar" enctype="multipart/form-data"><input name="caption" value="me">' +
      '<input type="file" name="avatar"><button>Upload</button></form>'
    : "";
app.get("/", (req, res) => res.send(`<html><body><h1>Profile API</h1><a href="/openapi.json">API</a>${avatarForm}</body></html>`));
app.post("/api/avatar", (req, res) => res.json({ caption: (req.body || {}).caption || "", uploaded: !!req.files }));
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
const setters = {
  "dot-prop": (o, p, v) => require("dot-prop").set(o, p, v),
  "set-value": (o, p, v) => require("set-value")(o, p, v),
  // object-path's withInheritedProps instance, which follows properties
  // the object inherits (its CVEs are in that mode).
  "object-path": (o, p, v) => require("object-path").withInheritedProps.set(o, p, v),
  dset: (o, p, v) => require("dset").dset(o, p, v),
  lodash: (o, p, v) => _.set(o, p, v),
  mpath: (o, p, v) => require("mpath").set(p, v, o),
  undefsafe: (o, p, v) => require("undefsafe")(o, p, v),
  "property-expr": (o, p, v) => require("property-expr").setter(p)(o, v),
  // convict's own store: a config with no schema, values set by path.
  convict: (o, p, v) => {
    const c = require("convict")({});
    c.set(p, v);
  },
  // JSON Pointer paths ("/theme/color").
  jsonpointer: (o, p, v) => require("jsonpointer").set(o, p, v),
  "json-pointer": (o, p, v) => require("json-pointer").set(o, p, v),
};
const setter = setters[process.env.SETTER || ""];
const settings = { theme: { color: "light" }, language: "en" };
const unflattens = {
  flat: (b) => require("flat").unflatten(b),
  "dot-object": (b) => require("dot-object").object(b),
};
const unflatten = unflattens[process.env.UNFLATTEN || ""];
const preferences = { theme: { color: "light" } };
if (unflatten) {
  app.post("/api/preferences", (req, res) => {
    Object.assign(preferences, unflatten(req.body));
    res.json(preferences);
  });
}
if (process.env.PATCH === "1") {
  app.patch("/api/settings", (req, res) => {
    require("fast-json-patch").applyPatch(settings, req.body);
    res.json(settings);
  });
}
if (setter) {
  app.get("/api/settings", (req, res) => res.json(settings));
  app.post("/api/settings", (req, res) => {
    setter(settings, req.body.path, req.body.value);
    res.json(settings);
  });
}
app.post("/api/profile", (req, res) => {
  merge(profile, req.body);
  res.json(profile);
});
const pointer = ["jsonpointer", "json-pointer"].includes(process.env.SETTER);
const extraPaths = {};
if (unflatten) {
  extraPaths["/api/preferences"] = {
    post: {
      summary: "Save preferences",
      requestBody: { content: { "application/json": { schema: { type: "object", properties: { "theme.color": { type: "string", example: "dark" } } } } } },
      responses: { 200: { description: "ok" } },
    },
  };
}
if (process.env.PATCH === "1") {
  extraPaths["/api/settings"] = {
    patch: {
      summary: "Change settings (JSON Patch)",
      requestBody: {
        content: {
          "application/json": {
            schema: {
              type: "array",
              items: { type: "object", properties: { op: { type: "string", example: "replace" }, path: { type: "string", example: "/theme/color" }, value: { type: "string", example: "dark" } } },
            },
            example: [{ op: "replace", path: "/theme/color", value: "dark" }],
          },
        },
      },
      responses: { 200: { description: "ok" } },
    },
  };
}
const settingsPaths = setter
  ? {
      "/api/settings": {
        get: { summary: "Get the settings", responses: { 200: { description: "ok" } } },
        post: {
          summary: "Set one setting",
          requestBody: {
            content: {
              "application/json": {
                schema: { type: "object", properties: { path: { type: "string", example: pointer ? "/theme/color" : "theme.color" }, value: { type: "string", example: "dark" } } },
              },
            },
          },
          responses: { 200: { description: "ok" } },
        },
      },
    }
  : {};
app.get("/openapi.json", (req, res) =>
  res.json({
    openapi: "3.0.3",
    info: { title: "Profile API", version: "1.0" },
    paths: {
      ...settingsPaths,
      ...extraPaths,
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
