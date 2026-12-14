# A blog with two habits: its link checker fetches the page a visitor came
# from (Referer), and its visitor stats look up the client's address
# (X-Forwarded-For) by name. Both are vulnerable on purpose.
import socket
import threading

import requests
from flask import Flask, request

app = Flask(__name__)


def check_link(url):
    try:
        requests.get(url, timeout=3)
    except Exception:
        pass


def geo(addr):
    try:
        socket.gethostbyname(addr)
    except Exception:
        pass


@app.route("/")
@app.route("/post/<int:n>")
def page(n=None):
    ref = request.headers.get("Referer", "")
    if ref.startswith(("http://", "https://")):
        threading.Thread(target=check_link, args=(ref,)).start()
    fwd = request.headers.get("X-Forwarded-For", "").split(",")[0].strip()
    if fwd:
        threading.Thread(target=geo, args=(fwd,)).start()
    links = "".join(f'<li><a href="/post/{i}">Post {i}</a></li>' for i in range(1, 4))
    return f"<html><head><title>Acme Blog</title></head><body><h1>Acme Blog</h1><ul>{links}</ul></body></html>"


@app.route("/safe/")
def safe():
    return "<html><head><title>Acme Blog</title></head><body><h1>Acme Blog</h1></body></html>"
