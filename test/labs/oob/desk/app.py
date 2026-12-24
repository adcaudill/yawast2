"""Blind stored XSS: the public site (port 8000) only says thank you; what it
stores is shown on the staff's pages (port 8001, not published), which the
`staff` browser opens every few seconds. See ../README.md."""
import html
import json
import threading

from flask import Flask, request

public, staff = Flask("public"), Flask("staff")
stored = {"ticket": [], "subject": [], "report": [], "agent": []}
profile = {"about": "Gardener"}


def page(body):
    return f"<!doctype html><html><body>{body}</body></html>"


@public.before_request
def log():
    stored["agent"].append(request.headers.get("User-Agent", ""))


@public.get("/")
def index():
    return page('<a href="/ticket">Ask for help</a> <a href="/report">Report a bug</a> <a href="/profile">Profile</a>')


@public.route("/ticket", methods=["GET", "POST"])
def ticket():
    if request.method == "POST":
        stored["ticket"].append(request.form.get("message", ""))
        stored["subject"].append(request.form.get("subject", ""))
        return page("<p>Thank you. We'll be in touch.</p>")
    return page('<form method="post"><input name="subject" maxlength="200"><textarea name="message"></textarea><button>Send</button></form>')


@public.route("/report", methods=["GET", "POST"])
def report():
    if request.method == "POST":
        stored["report"].append(request.form.get("details", ""))
        return page("<p>Thank you.</p>")
    return page('<form method="post"><textarea name="details"></textarea><button>Send</button></form>')


@public.route("/profile", methods=["GET", "POST"])
def edit():
    if request.method == "POST":
        profile["about"] = request.form.get("about", "")
        return page("<p>Saved.</p>")
    return page(f'<form method="post"><textarea name="about">{html.escape(profile["about"])}</textarea><button>Save</button></form>')


# Vulnerable: the message as sent; the subject in a script's string, its
# quotes not escaped; the User-Agent in a log viewer; the profile's text.
@staff.get("/tickets")
def tickets():
    return page("".join(f"<li>{t}</li>" for t in stored["ticket"][-100:]))


@staff.get("/subjects")
def subjects():
    return page("".join(f"<script>var s = '{s.replace('<', '')}';</script>" for s in stored["subject"][-100:]))


@staff.get("/log")
def logs():
    return page("".join(f"<li>{a}</li>" for a in stored["agent"][-100:]))


@staff.get("/people")
def people():
    return page(f"<p>{profile['about']}</p>")


# Not vulnerable: encoded.
@staff.get("/reports")
def reports():
    return page("".join(f"<li>{html.escape(r)}</li>" for r in stored["report"][-100:]))


@staff.get("/state")
def state():
    return json.dumps(profile)


if __name__ == "__main__":
    threading.Thread(target=lambda: staff.run(host="0.0.0.0", port=8001, threaded=True), daemon=True).start()
    public.run(host="0.0.0.0", port=8000, threaded=True)
