"""How stored XSS happens: inputs stored in SQLite and shown later, on the
same page or another, escaped the right way or one of the common wrong
ways. See ../README.md."""
import re
import secrets
import sqlite3

import bleach
from flask import Flask, abort, redirect, render_template_string, request, session
from markupsafe import Markup, escape

app = Flask(__name__)
app.secret_key = secrets.token_hex(16)
DB = "/tmp/lab.db"


def db():
    c = sqlite3.connect(DB)
    c.execute("CREATE TABLE IF NOT EXISTS items (kind TEXT, a TEXT, b TEXT, approved INTEGER DEFAULT 1)")
    c.execute("CREATE TABLE IF NOT EXISTS made (kind TEXT, body TEXT)")
    return c


def add(kind, a, b="", approved=1):
    with db() as c:
        c.execute("INSERT INTO items (kind, a, b, approved) VALUES (?, ?, ?, ?)", (kind, a, b, approved))


def items(kind, n=20):
    with db() as c:
        return c.execute("SELECT a, b FROM items WHERE kind = ? AND approved = 1 ORDER BY rowid DESC LIMIT ?", (kind, n)).fetchall()


def csrf():
    if "csrf" not in session:
        session["csrf"] = secrets.token_hex(8)
    return session["csrf"]


PAGE = """<html><body><h1>{{ title }}</h1>{{ body }}</body></html>"""


def page(title, body):
    return render_template_string(PAGE, title=title, body=Markup(body))


@app.route("/")
def index():
    links = ["guestbook", "comments", "profile", "members", "feedback", "reviews", "links", "notes", "suggestions", "safe-guestbook", "articles/new", "memos/new"]
    return page("Lab", "".join(f'<a href="/{l}">{l}</a> ' for l in links))


# 1. Shown on the same page, unescaped (a template marked |safe).
@app.route("/guestbook", methods=["GET", "POST"])
def guestbook():
    if request.method == "POST":
        add("guestbook", request.form.get("name", ""), request.form.get("message", ""))
    rows = "".join(f"<li><b>{escape(n)}</b>: {m}</li>" for n, m in items("guestbook"))
    form = '<form method="post"><input name="name"><textarea name="message"></textarea><button>Sign</button></form>'
    return page("Guestbook", form + "<ul>" + rows + "</ul>")


# 2. A CSRF token, post/redirect/get, and an attribute escaped without
#    single quotes (as htmlspecialchars(..., ENT_COMPAT) does).
def compat(s):
    return s.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;").replace('"', "&quot;")


@app.route("/comments", methods=["GET", "POST"])
def comments():
    if request.method == "POST":
        if request.form.get("csrf") != session.get("csrf"):
            abort(400)
        add("comments", request.form.get("author", ""), request.form.get("comment", ""))
        return redirect("/comments?posted=1")
    rows = "".join(f"<p title='{compat(c)}'>{escape(a)} commented</p>" for a, c in items("comments"))
    form = f'<form method="post"><input type="hidden" name="csrf" value="{csrf()}"><input name="author"><textarea name="comment"></textarea><button>Post</button></form>'
    return page("Comments", form + rows)


# 3. Saved on one page, shown on another, in a script: quotes escaped,
#    '<' and '/' kept.
@app.route("/profile", methods=["GET", "POST"])
def profile():
    if request.method == "POST":
        add("profile", request.form.get("display_name", ""))
        return page("Profile", "<p>Saved. See <a href=\"/members\">members</a>.</p>")
    return page("Profile", '<form method="post"><input name="display_name"><button>Save</button></form>')


@app.route("/members")
def members():
    names = ",".join("'" + n.replace("\\", "\\\\").replace("'", "\\'") + "'" for n, _ in items("profile"))
    return page("Members", f"<div id=list></div><script>var members = [{names}];</script>")


# 4. A sanitizer that only strips <script> elements.
@app.route("/feedback", methods=["GET", "POST"])
def feedback():
    if request.method == "POST":
        add("feedback", re.sub(r"(?is)<script.*?>.*?</script>|<script.*?>", "", request.form.get("text", "")))
    rows = "".join(f"<blockquote>{t}</blockquote>" for t, _ in items("feedback"))
    return page("Feedback", '<form method="post"><textarea name="text"></textarea><button>Send</button></form>' + rows)


# 5. An allowlist sanitizer (bleach): safe.
@app.route("/reviews", methods=["GET", "POST"])
def reviews():
    if request.method == "POST":
        add("reviews", bleach.clean(request.form.get("review", ""), tags={"b", "i", "em", "strong"}, strip=True))
    rows = "".join(f"<div class=review>{r}</div>" for r, _ in items("reviews"))
    return page("Reviews", '<form method="post"><textarea name="review"></textarea><button>Review</button></form>' + rows)


# 6. A website field, escaped, as a link: javascript: URLs pass.
@app.route("/links", methods=["GET", "POST"])
def links():
    if request.method == "POST":
        add("links", request.form.get("title", ""), request.form.get("website", ""))
    rows = "".join(f'<li><a href="{escape(u)}">{escape(t)}</a></li>' for t, u in items("links"))
    form = '<form method="post"><input name="title"><input type="url" name="website"><button>Add</button></form>'
    return page("Links", form + "<ul>" + rows + "</ul>")


# 7. A JSON API, rendered server-side unescaped.
@app.route("/api/notes", methods=["POST"])
def api_notes():
    data = request.get_json(silent=True) or {}
    add("notes", str(data.get("text", "")))
    return {"ok": True}


@app.route("/openapi.json")
def openapi():
    return {
        "openapi": "3.0.0", "info": {"title": "Notes", "version": "1"},
        "paths": {"/api/notes": {"post": {
            "summary": "Add a note",
            "requestBody": {"content": {"application/json": {"schema": {
                "type": "object", "properties": {"text": {"type": "string", "example": "hello"}}}}}},
            "responses": {"200": {"description": "Added"}}}}},
    }


@app.route("/notes")
def notes():
    rows = "".join(f"<article>{t}</article>" for t, _ in items("notes"))
    return page("Notes", rows)


# 8. Held for moderation: never shown.
@app.route("/suggestions", methods=["GET", "POST"])
def suggestions():
    if request.method == "POST":
        add("suggestions", request.form.get("idea", ""), approved=0)
        return page("Suggestions", "<p>Thanks: it will appear once approved.</p>")
    rows = "".join(f"<li>{i}</li>" for i, _ in items("suggestions"))
    return page("Suggestions", '<form method="post"><textarea name="idea"></textarea><button>Suggest</button></form><ul>' + rows + "</ul>")


# 9. Escaped: safe.
@app.route("/safe-guestbook", methods=["GET", "POST"])
def safe_guestbook():
    if request.method == "POST":
        add("safe", request.form.get("message", ""))
    rows = "".join(f"<li>{escape(m)}</li>" for m, _ in items("safe"))
    return page("Safe guestbook", '<form method="post"><textarea name="message"></textarea><button>Sign</button></form><ul>' + rows + "</ul>")


# 10. and 11. A form that makes a record and leads to its page, as most
# applications' do: a full scan's other checks spend its limit on records
# made before stored XSS is tested. The article is shown as sent; the memo
# is encoded.
def made(kind, show):
    @app.route(f"/{kind}/new", methods=["GET", "POST"], endpoint=f"new_{kind}")
    def new():
        if request.method == "POST":
            with db() as c:
                cur = c.execute("INSERT INTO made (kind, body) VALUES (?, ?)", (kind, request.form.get("body", "")))
                return redirect(f"/{kind}/{cur.lastrowid}")
        return page(f"New {kind}", '<form method="post"><textarea name="body"></textarea><button>Create</button></form>')

    @app.route(f"/{kind}/<int:n>", endpoint=f"one_{kind}")
    def one(n):
        with db() as c:
            row = c.execute("SELECT body FROM made WHERE kind = ? AND rowid = ?", (kind, n)).fetchone()
        if not row:
            abort(404)
        return page(kind.title(), f"<div>{show(row[0])}</div>")


made("articles", str)
made("memos", escape)


if __name__ == "__main__":
    app.run(host="0.0.0.0", port=8000, threaded=True)
