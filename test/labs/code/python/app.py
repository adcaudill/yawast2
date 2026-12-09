from flask import Flask, request
from markupsafe import escape

app = Flask(__name__)
INDEX = '''<html><body><ul><li><a href="/calc?expr=6*7">Calculator</a></li><li><a href="/greet?name=friend">Greeting</a></li><li><a href="/label?name=friend">Label</a></li><li><a href="/errors?name=friend">Save</a></li><li><a href="/blind?name=friend">Track</a></li><li><a href="/silent?name=friend">Log</a></li><li><a href="/search?q=widget">Search</a></li><li><a href="/safe?name=friend">Safe</a></li></ul></body></html>'''


@app.route("/")
def index():
    return INDEX


@app.route("/calc")
def calc():
    return "<p>Result: %s</p>" % eval(request.args.get("expr", "0"))


@app.route("/greet")
def greet():
    return "<p>%s</p>" % eval("'Hello, " + request.args.get("name", "") + "'")


@app.route("/label")
def label():
    return "<p>%s</p>" % eval('"Label: ' + request.args.get("name", "") + '"')


@app.route("/errors")
def errors():
    try:
        exec("saved = '" + request.args.get("name", "") + "'")
        return "<p>Saved.</p>"
    except Exception as e:  # shown, as many apps do
        return "<p>Error: %s</p>" % escape(str(e)), 500


@app.route("/blind")
def blind():
    try:
        exec("event = '" + request.args.get("name", "") + "'")
        return "<p>Thanks.</p>"
    except Exception:
        return "<p>Something went wrong.</p>", 500


@app.route("/silent")
def silent():
    try:
        exec("entry = '" + request.args.get("name", "") + "'")
    except Exception:
        pass
    return "<p>Logged.</p>"


@app.route("/search")
def search():
    # SQL injection, not code injection: a quote breaks the query.
    import sqlite3
    db = sqlite3.connect(":memory:")
    db.executescript("CREATE TABLE items (name TEXT); INSERT INTO items VALUES ('widget'), ('gadget');")
    try:
        rows = db.execute("SELECT name FROM items WHERE name LIKE '%" + request.args.get("q", "") + "%'").fetchall()
        return "<p>%s</p>" % escape(", ".join(r[0] for r in rows))
    except Exception:
        return "<p>Search failed.</p>", 500


@app.route("/safe")
def safe():
    return "<p>Hello, %s</p>" % escape(request.args.get("name", ""))


if __name__ == "__main__":
    app.run(host="0.0.0.0", port=8000, threaded=True)
