"""Stored values shown somewhere other than where they were sent: to
another account, or by a page's script. A customer and an agent sign in;
each sees its own pages. See ../README.md."""
import secrets
import sqlite3

from flask import Flask, abort, jsonify, redirect, render_template_string, request, session
from markupsafe import Markup, escape

app = Flask(__name__)
app.secret_key = secrets.token_hex(16)
DB = "/tmp/helpdesk.db"
USERS = {"customer": "customer-pass-1", "agent": "agent-pass-1"}


def db():
    c = sqlite3.connect(DB)
    c.execute("CREATE TABLE IF NOT EXISTS items (kind TEXT, text TEXT)")
    return c


def add(kind, text):
    with db() as c:
        c.execute("INSERT INTO items VALUES (?, ?)", (kind, text))


def items(kind):
    with db() as c:
        return [r[0] for r in c.execute("SELECT text FROM items WHERE kind = ? ORDER BY rowid DESC LIMIT 30", (kind,))]


def page(title, body):
    nav = ""
    if "user" in session:
        links = ["ticket", "complaint", "company", "chat", "wall"]
        if session["user"] == "agent":
            links += ["agent/tickets", "agent/complaints", "agent/invoices"]
        nav = "".join(f'<a href="/{l}">{l}</a> ' for l in links) + f"<p>Signed in as {session['user']}</p>"
    return render_template_string("<html><body><h1>{{ t }}</h1>{{ b }}</body></html>", t=title, b=Markup(nav + body))


@app.before_request
def signed_in():
    if request.path != "/login" and "user" not in session:
        return redirect("/login")
    if request.path.startswith("/agent/") and session["user"] != "agent":
        abort(403)


@app.route("/login", methods=["GET", "POST"])
def login():
    if request.method == "POST":
        user = request.form.get("username", "")
        if USERS.get(user) == request.form.get("password"):
            session["user"] = user
            return redirect("/")
        return page("Sign in", "<p>Wrong name or password.</p>"), 401
    return page("Sign in", '<form method="post"><input name="username"><input type="password" name="password"><button>Sign in</button></form>')


@app.route("/")
def index():
    return page("Help desk", "<p>How can we help?</p>")


def sent(kind, field):
    """A form that only says thank you."""
    if request.method == "POST":
        add(kind, request.form.get(field, ""))
        return page(kind.title(), "<p>Thank you. We'll be in touch.</p>")
    return page(kind.title(), f'<form method="post"><textarea name="{field}"></textarea><button>Send</button></form>')


# 1. Shown to the agent, unescaped.
@app.route("/ticket", methods=["GET", "POST"])
def ticket():
    return sent("ticket", "message")


@app.route("/agent/tickets")
def tickets():
    return page("Tickets", "".join(f"<li>{t}</li>" for t in items("ticket")))


# 2. Shown to the agent, escaped: safe.
@app.route("/complaint", methods=["GET", "POST"])
def complaint():
    return sent("complaint", "text")


@app.route("/agent/complaints")
def complaints():
    return page("Complaints", "".join(f"<li>{escape(t)}</li>" for t in items("complaint")))


# 3. Stored with a parameter, then put in SQL by the agent's page.
@app.route("/company", methods=["GET", "POST"])
def company():
    return sent("company", "name")


@app.route("/agent/invoices")
def invoices():
    rows = []
    for name in items("company"):
        try:
            with db() as c:
                rows += c.execute(f"SELECT count(*) FROM items WHERE kind = 'invoice' AND text = '{name}'").fetchall()
        except sqlite3.Error as e:
            return page("Invoices", f"<pre>sqlite3.OperationalError: {escape(e)}</pre>"), 500
    return page("Invoices", f"<p>{len(rows)} companies</p>")


# 4. and 5. Drawn by the page's script, as markup and as text.
def drawn(kind, prop):
    if request.method == "POST":
        add(kind, request.form.get("body", ""))
    return page(kind.title(), '<form method="post"><textarea name="body"></textarea><button>Send</button></form><div id="list"></div>'
                f"""<script>fetch("/api/{kind}").then((r) => r.json()).then((all) => all.forEach((t) => {{
  const d = document.createElement("div"); d.{prop} = t; document.getElementById("list").append(d);
}}));</script>""")


@app.route("/chat", methods=["GET", "POST"])
def chat():
    return drawn("chat", "innerHTML")


@app.route("/wall", methods=["GET", "POST"])
def wall():
    return drawn("wall", "textContent")


@app.route("/api/<kind>")
def api(kind):
    if kind not in ("chat", "wall"):
        abort(404)
    return jsonify(items(kind))


if __name__ == "__main__":
    app.run(host="0.0.0.0", port=8000, threaded=True)
