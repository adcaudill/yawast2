# Blind template injection: the name goes into a template's source, which
# is rendered for an email nothing shows. Vulnerable on purpose.
from flask import Flask, request
from jinja2 import Environment
from mako.template import Template as MakoTemplate
from tornado.template import Template as TornadoTemplate

app = Flask(__name__)
THANKS = "<p>Thanks, we'll email you.</p>"


def name():
    return request.args.get("name", "Alice")


@app.route("/")
def index():
    return ('<ul><li><a href="/jinja?name=Alice">Jinja2</a></li><li><a href="/mako?name=Alice">Mako</a></li>'
            '<li><a href="/tornado?name=Alice">Tornado</a></li><li><a href="/safe/jinja?name=Alice">Jinja2 (safe)</a></li></ul>')


@app.route("/jinja")
def jinja():
    try:
        Environment().from_string("Hello " + name()).render()
    except Exception:
        pass
    return THANKS


@app.route("/mako")
def mako():
    try:
        MakoTemplate("Hello " + name()).render()
    except Exception:
        pass
    return THANKS


@app.route("/tornado")
def tornado():
    try:
        TornadoTemplate("Hello " + name()).generate()
    except Exception:
        pass
    return THANKS


@app.route("/safe/jinja")
def safe_jinja():
    Environment().from_string("Hello {{ name }}").render(name=name())
    return THANKS
