# Flask's set_cookie quotes a value with semicolons: the value is planted,
# its attributes aren't.
from flask import Flask, make_response, request

app = Flask(__name__)


@app.route("/")
def index():
    return '<html><head><title>Prefs</title></head><body><a href="/prefs?theme=dark">Dark</a></body></html>'


@app.route("/prefs")
def prefs():
    resp = make_response("<html><body>Saved</body></html>")
    resp.set_cookie("theme", request.args.get("theme", "light"), httponly=True, samesite="Lax")
    return resp
