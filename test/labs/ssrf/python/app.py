# Pages that fetch the URL they're given: vulnerable on purpose, but /safe.
import html
import urllib.request
from urllib.parse import urlparse

import requests
from flask import Flask, request

app = Flask(__name__)


def page(title, body):
    return f"<html><head><title>{title}</title></head><body><h1>{title}</h1>{body}</body></html>"


@app.route("/")
def index():
    return page("SSRF lab", '<ul><li><a href="/preview?url=https://example.com/">Link preview</a></li>'
                '<li><a href="/webhook?url=https://example.com/hook">Test a webhook</a></li>'
                '<li><a href="/filtered?url=https://example.com/">Preview (filtered)</a></li>'
                '<li><a href="/reader?url=https://example.com/">Reader</a></li>'
                '<li><a href="/safe?url=https://example.com/">Preview (safe)</a></li></ul>')


@app.route("/preview")
def preview():
    try:
        text = requests.get(request.args.get("url", ""), timeout=3).text
        return page("Link preview", "<pre>" + html.escape(text[:4000]) + "</pre>")
    except Exception:
        return page("Link preview", "<p>Nothing to show.</p>")


@app.route("/webhook")
def webhook():
    try:
        r = requests.post(request.args.get("url", ""), json={"test": True}, timeout=3)
        return page("Webhook test", f"<p>Delivered: {r.status_code}</p>")
    except Exception as e:
        return page("Webhook test", "<p>Delivery failed: " + html.escape(str(e)) + "</p>")


BLOCKED = ("127.0.0.1", "localhost", "169.254.169.254")


@app.route("/filtered")
def filtered():
    url = request.args.get("url", "")
    if any(b in url for b in BLOCKED):
        return page("Link preview", "<p>That address is not allowed.</p>")
    try:
        text = requests.get(url, timeout=3).text
        return page("Link preview", "<pre>" + html.escape(text[:4000]) + "</pre>")
    except Exception:
        return page("Link preview", "<p>Nothing to show.</p>")


@app.route("/reader")
def reader():
    try:
        with urllib.request.urlopen(request.args.get("url", ""), timeout=3) as r:
            return page("Reader", "<pre>" + html.escape(r.read(4000).decode("utf-8", "replace")) + "</pre>")
    except Exception:
        return page("Reader", "<p>Couldn't read it.</p>")


@app.route("/safe")
def safe():
    url = request.args.get("url", "")
    if urlparse(url).scheme != "https" or urlparse(url).hostname != "example.com":
        return page("Link preview", "<p>Only https://example.com/ can be previewed.</p>")
    return page("Link preview", "<p>example.com</p>")
