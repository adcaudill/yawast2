// A deliberately injectable Express application over a real MongoDB, for
// validating yawast's NoSQL injection check. Express 4 parses query strings
// and urlencoded bodies with qs, so name[$ne]=x arrives as {name: {$ne: "x"}};
// JSON bodies pass objects through. Each context has modes (what the page
// shows) and a safe twin. Run it only in the lab's network, on 127.0.0.1.
const express = require("express");
const { MongoClient } = require("mongodb");

const app = express();
app.use(express.urlencoded({ extended: true }));
app.use(express.json());

const client = new MongoClient("mongodb://mongo:27017");
let db;

async function ready() {
  if (db) return db;
  await client.connect();
  db = client.db("lab");
  await db.collection("items").deleteMany({});
  await db.collection("items").insertMany([{ name: "alpha" }, { name: "beta" }, { name: "gamma" }]);
  await db.collection("users").deleteMany({});
  await db.collection("users").insertOne({ username: "admin", password: "S3cret-" + Math.random() });
  return db;
}

const esc = (s) => String(s).replace(/[&<>"']/g, (c) => `&#${c.charCodeAt(0)};`);
const page = (title, body) => `<!doctype html><html><head><title>${esc(title)}</title></head><body><h1>${esc(title)}</h1>${body}</body></html>`;

// The value as each location delivers it; safe twins cast it to a string.
const input = (req, name) => (req.body && req.body[name] !== undefined ? req.body[name] : req.query[name]);

// Contexts: the query each runs.
const contexts = {
  find: async (d, v) => (await d.collection("items").find({ name: v }).toArray()).map((r) => r.name),
  login: async (d, v, req, safe) => {
    let pw = input(req, "password");
    if (safe) pw = String(pw ?? "");
    const u = await d.collection("users").findOne({ username: v, password: pw });
    return u ? ["Welcome, " + u.username] : [];
  },
  where: async (d, v) => (await d.collection("items").find({ $where: "this.name == '" + v + "'" }).toArray()).map((r) => r.name),
};

async function respond(req, res, ctx, mode, safe) {
  const title = `Express: ${ctx} (${mode})`;
  let v = input(req, ctx === "login" ? "username" : "name");
  // Safe: a string, and for $where, only a word (a string is still
  // JavaScript once concatenated into the expression).
  if (safe) v = String(v ?? "");
  if (safe && ctx === "where" && !/^[A-Za-z0-9]*$/.test(v)) v = "";
  try {
    const rows = await contexts[ctx](await ready(), v, req, safe);
    if (mode === "blind") return res.send(page(title, "<p>Thank you.</p>"));
    if (mode === "json") return res.json({ items: rows });
    if (ctx === "login") return res.send(page(title, rows.length ? `<p>${esc(rows[0])}</p>` : "<p>Invalid username or password.</p>"));
    return res.send(page(title, `<ul>${rows.map((r) => `<li>${esc(r)}</li>`).join("")}</ul><p>${rows.length} items</p>`));
  } catch (e) {
    if (mode === "error") return res.status(500).send(page(title, `<p class="error">Database error: ${esc(e.message)}</p>`));
    if (mode === "json") return res.status(500).json({ error: e.message });
    if (mode === "blind") return res.send(page(title, "<p>Thank you.</p>"));
    return res.status(500).send(page(title, "<p>An error occurred.</p>"));
  }
}

const modes = ["error", "json", "generic", "blind"];
for (const ctx of Object.keys(contexts)) {
  for (const mode of [...modes, "safe"]) {
    const safe = mode === "safe";
    const m = safe ? "generic" : mode;
    app.get(`/express/${ctx}/${mode}`, (req, res) => respond(req, res, ctx, m, safe));
    app.post(`/express/${ctx}/${mode}`, (req, res) => respond(req, res, ctx, m, safe));
  }
}

app.get("/express/", (req, res) => {
  const links = [];
  const forms = [];
  for (const ctx of Object.keys(contexts)) {
    for (const mode of [...modes, "safe"]) {
      if (ctx === "login") {
        forms.push(`<form method="post" action="/express/login/${mode}"><input name="username" value="guest">` +
          `<input type="password" name="password" value="guest"><button>Sign in (${mode})</button></form>`);
      } else {
        links.push(`<li><a href="/express/${ctx}/${mode}?name=alpha">${ctx} / ${mode}</a></li>`);
        forms.push(`<form method="post" action="/express/${ctx}/${mode}"><input name="name" value="alpha"><button>Search ${ctx} (${mode})</button></form>`);
      }
    }
  }
  res.send(page("Express lab", `<ul>${links.join("")}</ul>${forms.join("")}<p><a href="/express/openapi.json">API</a></p>`));
});

// JSON API: the same contexts with JSON bodies, described for discovery.
app.get("/express/openapi.json", (req, res) => {
  const paths = {};
  for (const ctx of Object.keys(contexts)) {
    for (const mode of [...modes, "safe"]) {
      const props = ctx === "login" ? { username: { type: "string", example: "guest" }, password: { type: "string", example: "guest" } }
        : { name: { type: "string", example: "alpha" } };
      paths[`/api/${ctx}/${mode}`] = { post: { operationId: `${ctx}-${mode}`, summary: `Search (${ctx}, ${mode})`,
        requestBody: { required: true, content: { "application/json": { schema: { type: "object", properties: props } } } },
        responses: { 200: { description: "Results" } } } };
    }
  }
  res.json({ openapi: "3.0.3", info: { title: "Express lab API", version: "1" }, servers: [{ url: "/express" }], paths });
});
for (const ctx of Object.keys(contexts)) {
  for (const mode of [...modes, "safe"]) {
    const safe = mode === "safe";
    app.post(`/express/api/${ctx}/${mode}`, (req, res) => respond(req, res, ctx, safe ? "json" : mode, safe));
  }
}

app.get("/express/ready", async (req, res) => {
  try { await ready(); res.send("ready"); } catch (e) { res.status(503).send(e.message); }
});

app.listen(3000, "0.0.0.0");
