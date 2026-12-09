"""The application behind each front end: it reflects q unescaped (as a
template with escaping turned off would) on /search, escaped on /safe."""
from flask import Flask, request
from markupsafe import escape

app = Flask(__name__)


@app.route("/")
def index():
    return '<html><body><a href="/search?q=widgets">Search</a> <a href="/safe?q=widgets">Safe search</a></body></html>'


@app.route("/search")
def search():
    return "<html><body><p>Results for " + request.args.get("q", "") + "</p></body></html>"


@app.route("/safe")
def safe():
    return "<html><body><p>Results for %s</p></body></html>" % escape(request.args.get("q", ""))


if __name__ == "__main__":
    app.run(host="0.0.0.0", port=8000, threaded=True)
