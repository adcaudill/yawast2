"""A Flask app with Flask-WTF: /protected uses CSRFProtect; /unchecked
renders the token (form.hidden_tag()) but is exempted from the check."""
from flask import Flask, render_template_string, request
from flask_wtf import FlaskForm
from flask_wtf.csrf import CSRFProtect
from wtforms import StringField

app = Flask(__name__)
app.config["SECRET_KEY"] = "lab-only-not-secret"
csrf = CSRFProtect(app)

class EmailForm(FlaskForm):
    email = StringField("email")

PAGE = '<form method="post" action="{{ action }}">{{ form.hidden_tag() }}{{ form.email() }}<input type="submit" value="Save"></form>'

def handle(action):
    form = EmailForm(meta={"csrf": True})
    if request.method == "POST":
        return "<p>Saved " + (request.form.get("email") or "") + "</p>"
    return render_template_string(PAGE, form=form, action=action)

@app.route("/protected", methods=["GET", "POST"])
def protected():
    return handle("/protected")

@app.route("/unchecked", methods=["GET", "POST"])
@csrf.exempt
def unchecked():
    return handle("/unchecked")

# A client-rendered page whose script POSTs JSON to two APIs on load, with
# Flask-WTF's documented pattern: X-CSRFToken from a meta tag.
SPA = """<!doctype html><html><head><meta name="csrf-token" content="{{ csrf_token() }}">
<script src="/app.js" defer></script></head><body><div id="root"></div><noscript>Enable JavaScript.</noscript></body></html>"""
APP_JS = """var t = document.querySelector("meta[name=csrf-token]").content;
["/api/protected", "/api/unchecked"].forEach(function (p) {
  fetch(p, {method: "POST", headers: {"Content-Type": "application/json", "X-CSRFToken": t}, body: JSON.stringify({seen: true})});
});
document.getElementById("root").textContent = "Notifications";"""

@app.route("/spa")
def spa():
    return render_template_string(SPA)

@app.route("/app.js")
def app_js():
    return APP_JS, 200, {"Content-Type": "text/javascript"}

@app.route("/api/protected", methods=["POST"])
def api_protected():
    request.get_json(force=True, silent=True)
    return {"ok": True}

@app.route("/api/unchecked", methods=["POST"])
@csrf.exempt
def api_unchecked():
    request.get_json(force=True, silent=True)
    return {"ok": True}

@app.route("/")
def index():
    return '<a href="/protected">protected</a> <a href="/unchecked">unchecked</a> <a href="/spa">app</a>'
