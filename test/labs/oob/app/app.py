"""Blind flaws for yawast's out-of-band checks: each answers the same
whatever the payload does, so only the out-of-band callback shows it.

/fetch?url=   fetches the URL (server-side request forgery)
/ping?host=   runs `nslookup <host>` in a shell (command injection)
/xml (POST)   parses XML with external entities resolved (XXE)

The /safe/ twins validate their input and are not vulnerable.
"""
import io
import subprocess
import xml.sax
import xml.sax.handler
import urllib.request

from flask import Flask, request
from lxml import etree

app = Flask(__name__)


@app.get("/")
def index():
    return ('<html><body><h1>OOB lab</h1>'
            '<a href="/fetch?url=http://example.com/">fetch</a> '
            '<a href="/ping?host=example.com">ping</a> '
            '<a href="/safe/fetch?url=http://example.com/">safe fetch</a> '
            '<a href="/safe/ping?host=example.com">safe ping</a> '
            '<form method="post" action="/xml" enctype="text/plain"><textarea name="x"></textarea></form>'
            '</body></html>')


@app.get("/fetch")
def fetch():
    try:
        urllib.request.urlopen(request.args.get("url", ""), timeout=3).read(64)  # noqa: S310 - the flaw under test
    except Exception:  # noqa: BLE001
        pass
    return "<p>Thanks, we'll take a look.</p>"


@app.get("/safe/fetch")
def safe_fetch():
    # Only example.com, which the lab can't reach anyway.
    return "<p>Thanks, we'll take a look.</p>"


@app.get("/ping")
def ping():
    subprocess.run("nslookup " + request.args.get("host", "") + " >/dev/null 2>&1",  # noqa: S602 - the flaw under test
                   shell=True, timeout=5, check=False)
    return "<p>Done.</p>"


@app.get("/safe/ping")
def safe_ping():
    host = request.args.get("host", "")
    if host.replace(".", "").replace("-", "").isalnum():
        subprocess.run(["true", host], timeout=5, check=False)
    return "<p>Done.</p>"


@app.post("/xml")
def xml_post():
    # xml.sax with external general entities on fetches them (urllib).
    # (lxml's libxml2 has no HTTP client from 2.14 on.)
    try:
        parser = xml.sax.make_parser()
        parser.setFeature(xml.sax.handler.feature_external_ges, True)
        parser.setContentHandler(xml.sax.handler.ContentHandler())
        parser.parse(io.BytesIO(request.get_data()))
    except Exception:  # noqa: BLE001
        pass
    return "<p>Received.</p>", 200, {"Content-Type": "text/html"}


@app.post("/safe/xml")
def safe_xml_post():
    try:
        etree.fromstring(request.get_data(), etree.XMLParser(resolve_entities=False, no_network=True))
    except Exception:  # noqa: BLE001
        pass
    return "<p>Received.</p>", 200, {"Content-Type": "text/html"}


if __name__ == "__main__":
    app.run(host="0.0.0.0", port=8000)
