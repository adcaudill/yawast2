from flask import Flask, render_template, request

app = Flask(__name__)


def web_url(v, default):
    """The usual check: http(s) or a path (javascript: refused)."""
    if v.lower().startswith(("http://", "https://")) or v.startswith("/"):
        return v
    return default


@app.route("/")
def index():
    return render_template("index.html")


@app.route("/theme")
def theme():
    return render_template("theme.html", accent=request.args.get("accent", "teal"))


@app.route("/banner")
def banner():
    return render_template("banner.html", bg=request.args.get("bg", "white"))


@app.route("/print")
def print_page():
    return render_template("print.html", sheet=request.args.get("stylesheet", "/static/print.css"))


@app.route("/story")
def story():
    return render_template("story.html", back=web_url(request.args.get("back", "/"), "/"))


@app.route("/signin", methods=["GET", "POST"])
def signin():
    return render_template("signin.html", action=web_url(request.args.get("continue", "/signin"), "/signin"))


@app.route("/handbook/")
def handbook():
    return render_template("handbook.html", base=web_url(request.args.get("base", "/handbook/"), "/handbook/"))


@app.route("/handbook/js/handbook.js")
def handbook_js():
    return "document.title = 'Handbook';", 200, {"Content-Type": "text/javascript"}


if __name__ == "__main__":
    app.run(host="0.0.0.0", port=8000)
