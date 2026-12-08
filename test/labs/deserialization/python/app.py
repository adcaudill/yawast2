"""A preferences cookie: pickled (/, the flaw) or signed JSON (/safe/)."""
import base64
import pickle

from flask import Flask, make_response, request
from itsdangerous import BadSignature, URLSafeSerializer

app = Flask(__name__)
signer = URLSafeSerializer("lab-secret-not-real")
PREFS = {"name": "alice", "theme": "dark"}


def page(name):
    return f"<html><body><h1>Preferences</h1><p>Welcome back, {name}!</p><a href='/safe/'>safe</a></body></html>"


@app.route("/")
def index():
    raw = request.cookies.get("prefs")
    if raw is None:
        resp = make_response(page(PREFS["name"]))
        resp.set_cookie("prefs", base64.b64encode(pickle.dumps(PREFS)).decode())
        return resp
    try:
        prefs = pickle.loads(base64.b64decode(raw))
        name = prefs["name"]
    except Exception:  # noqa: BLE001 - generic errors, as in production
        return "Something went wrong", 500
    return page(name)


@app.route("/safe/")
def safe():
    raw = request.cookies.get("prefs_safe")
    if raw is None:
        resp = make_response(page(PREFS["name"]))
        resp.set_cookie("prefs_safe", signer.dumps(PREFS), path="/safe/")
        return resp
    try:
        return page(signer.loads(raw)["name"])
    except (BadSignature, KeyError):
        return "Something went wrong", 500
