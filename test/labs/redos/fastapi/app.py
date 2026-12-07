"""FastAPI with a form (python-multipart parses it, Content-Type included:
CVE-2024-24762 in 0.0.6), and the shared /search pattern on Python's re."""
import re

from fastapi import FastAPI, Form
from fastapi.responses import HTMLResponse, PlainTextResponse

app = FastAPI()
NAME = re.compile(r"^(\w+\s?)*$")


@app.get("/", response_class=HTMLResponse)
def index():
    return """<!doctype html><title>ReDoS lab: FastAPI</title><h1>FastAPI</h1>
<form action="/login" method="post"><input name="username" value="alice">
<input type="password" name="password"><button>Sign in</button></form>
<form action="/search"><input name="q" value="alice"><button>Search</button></form>"""


@app.post("/login", response_class=PlainTextResponse)
def login(username: str = Form(""), password: str = Form("")):
    return "Invalid username or password."


@app.get("/search", response_class=PlainTextResponse)
def search(q: str = ""):
    return "valid" if NAME.match(q) else "invalid"
