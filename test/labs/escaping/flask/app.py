from flask import Flask, render_template, request

app = Flask(__name__)
PAGES = ["onclick", "attr", "script", "tojson"]


@app.route("/")
def index():
    return "".join(f'<a href="/{p}?q=x">{p}</a> ' for p in PAGES)


@app.route("/<page>")
def page(page):
    if page not in PAGES:
        return "not found", 404
    return render_template(page + ".html", q=request.args.get("q", ""))


if __name__ == "__main__":
    app.run(host="0.0.0.0", port=8000, threaded=True)
