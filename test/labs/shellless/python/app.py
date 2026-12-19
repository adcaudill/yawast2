# A small Flask app with the classic mistakes, on Chainguard's minimal
# Python image, which has no shell and almost no programs: Python only.
#   /ping?host=      a shell command built from input (subprocess, shell=True)
#   /calc?expr=      eval() of input (code injection)
#   /greet?name=     a Jinja2 template built from input (template injection)
# Errors come back as the exception's text, as many apps answer them.
import subprocess

from flask import Flask, request, render_template_string

app = Flask(__name__)


@app.get("/")
def home():
    return ('<!doctype html><title>Tools</title><h1>Network tools</h1>'
            '<form action="/ping"><input name="host" value="127.0.0.1"><button>Ping</button></form>'
            '<form action="/calc"><input name="expr" value="2+2"><button>Calculate</button></form>'
            '<form action="/greet"><input name="name" value="visitor"><button>Greet</button></form>')


@app.get("/ping")
def ping():
    host = request.args.get("host", "127.0.0.1")
    try:
        out = subprocess.run("ping -c 1 " + host, shell=True, capture_output=True, text=True, timeout=10)
        return "<pre>" + out.stdout + out.stderr + "</pre>"
    except Exception as e:  # noqa: BLE001 - the lab shows the error
        return "<pre>error: " + str(e) + "</pre>", 500


@app.get("/calc")
def calc():
    expr = request.args.get("expr", "2+2")
    try:
        return "<p>Result: " + str(eval(expr)) + "</p>"  # noqa: S307 - the lab's flaw
    except Exception as e:  # noqa: BLE001
        return "<p>error: " + str(e) + "</p>", 400


@app.get("/greet")
def greet():
    name = request.args.get("name", "visitor")
    return render_template_string("<p>Hello, " + name + "!</p>")  # the lab's flaw


if __name__ == "__main__":
    app.run(host="0.0.0.0", port=8000)
