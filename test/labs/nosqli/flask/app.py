"""A deliberately injectable Flask application over a real MongoDB. Flask's
query strings and forms are strings; JSON bodies pass objects through to
the query. Run it only in the lab's network, on 127.0.0.1."""
import html
import random

from flask import Flask, jsonify, request
from pymongo import MongoClient

app = Flask(__name__)
db = MongoClient("mongodb://mongo:27017", serverSelectionTimeoutMS=5000)["labflask"]
_ready = False


def ready():
    global _ready
    if not _ready:
        db.items.delete_many({})
        db.items.insert_many([{"name": "alpha"}, {"name": "beta"}, {"name": "gamma"}])
        db.users.delete_many({})
        db.users.insert_one({"username": "admin", "password": "S3cret-%d" % random.randint(0, 10**9)})
        _ready = True


def find(v, body):
    return [r["name"] for r in db.items.find({"name": v})]


def login(v, body):
    u = db.users.find_one({"username": v, "password": body.get("password")})
    return ["Welcome, " + u["username"]] if u else []


def where(v, body):
    return [r["name"] for r in db.items.find({"$where": "this.name == '" + str(v) + "'"})]


CONTEXTS = {"find": find, "login": login, "where": where}
MODES = ["error", "json", "generic", "blind"]


def page(title, body):
    return f"<!doctype html><html><head><title>{html.escape(title)}</title></head><body><h1>{html.escape(title)}</h1>{body}</body></html>"


def respond(ctx, mode, safe, body):
    ready()
    title = f"Flask: {ctx} ({mode})"
    v = body.get("username" if ctx == "login" else "name")
    if safe:
        v = str(v if v is not None else "")
        body = {k: str(x) for k, x in body.items()}
        if ctx == "where" and not v.isalnum():
            v = ""  # a string is still JavaScript once concatenated into $where
    try:
        rows = CONTEXTS[ctx](v, body)
    except Exception as e:  # noqa: BLE001 - the error is what the page shows
        if mode == "error":
            return page(title, f'<p class="error">Database error: {html.escape(str(e))}</p>'), 500
        if mode == "json":
            return jsonify({"error": str(e)}), 500
        if mode == "blind":
            return page(title, "<p>Thank you.</p>")
        return page(title, "<p>An error occurred.</p>"), 500
    if mode == "blind":
        return page(title, "<p>Thank you.</p>")
    if mode == "json":
        return jsonify({"items": rows})
    if ctx == "login":
        return page(title, f"<p>{html.escape(rows[0])}</p>" if rows else "<p>Invalid username or password.</p>")
    return page(title, "<ul>" + "".join(f"<li>{html.escape(r)}</li>" for r in rows) + f"</ul><p>{len(rows)} items</p>")


@app.route("/flask/<ctx>/<mode>", methods=["GET", "POST"])
def endpoint(ctx, mode):
    if ctx not in CONTEXTS or mode not in MODES + ["safe"]:
        return "not found", 404
    body = dict(request.values.items())
    return respond(ctx, "generic" if mode == "safe" else mode, mode == "safe", body)


@app.route("/flask/api/<ctx>/<mode>", methods=["POST"])
def api(ctx, mode):
    if ctx not in CONTEXTS or mode not in MODES + ["safe"]:
        return "not found", 404
    body = request.get_json(silent=True) or {}
    return respond(ctx, "json" if mode == "safe" else mode, mode == "safe", body)


@app.route("/flask/")
def index():
    links, forms = [], []
    for ctx in CONTEXTS:
        for mode in MODES + ["safe"]:
            if ctx == "login":
                forms.append(f'<form method="post" action="/flask/login/{mode}"><input name="username" value="guest">'
                             f'<input type="password" name="password" value="guest"><button>Sign in ({mode})</button></form>')
            else:
                links.append(f'<li><a href="/flask/{ctx}/{mode}?name=alpha">{ctx} / {mode}</a></li>')
    return page("Flask lab", "<ul>" + "".join(links) + "</ul>" + "".join(forms) + '<p><a href="/flask/openapi.json">API</a></p>')


@app.route("/flask/openapi.json")
def openapi():
    paths = {}
    for ctx in CONTEXTS:
        props = ({"username": {"type": "string", "example": "guest"}, "password": {"type": "string", "example": "guest"}}
                 if ctx == "login" else {"name": {"type": "string", "example": "alpha"}})
        for mode in MODES + ["safe"]:
            paths[f"/api/{ctx}/{mode}"] = {"post": {"operationId": f"{ctx}-{mode}", "summary": f"Search ({ctx}, {mode})",
                "requestBody": {"required": True, "content": {"application/json": {"schema": {"type": "object", "properties": props}}}},
                "responses": {"200": {"description": "Results"}}}}
    return jsonify({"openapi": "3.0.3", "info": {"title": "Flask lab API", "version": "1"}, "servers": [{"url": "/flask"}],
                    "paths": paths})


@app.route("/flask/ready")
def is_ready():
    try:
        ready()
        return "ready"
    except Exception as e:  # noqa: BLE001
        return str(e), 503


if __name__ == "__main__":
    app.run(host="0.0.0.0", port=8000, threaded=True)
