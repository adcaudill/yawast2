"""CORS configured with Flask-CORS (5.0.1), the usual ways, for a site at
localhost (stand-in for example.com)."""
from flask import Flask, jsonify
from flask_cors import CORS

app = Flask(__name__)
CONFIGS = {
    # origins="*" with credentials: Flask-CORS answers with the request's
    # origin, not "*".
    "reflect": "*",
    # Subdomains by regular expression (Flask-CORS matches it how it will).
    "subdomains": [r"https://.*\.localhost(:\d+)?"],
    # The scheme left optional.
    "any-scheme": [r"https?://localhost(:\d+)?"],
    # Exact origins: safe.
    "exact": ["https://app.localhost", "https://localhost"],
}
CORS(app, resources={f"/{name}": {"origins": o} for name, o in CONFIGS.items()}, supports_credentials=True)


def handler(name):
    return lambda: jsonify(user="guest", config=name)


for name in CONFIGS:
    app.add_url_rule(f"/{name}", name, handler(name))


@app.route("/")
def index():
    links = "".join(f'<li><a href="/{n}">{n}</a></li>' for n in CONFIGS)
    return f"<html><body><h1>Flask-CORS</h1><ul>{links}</ul></body></html>"
