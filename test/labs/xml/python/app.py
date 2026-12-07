"""A deliberately injectable Flask application over lxml (libxml2 and
libxslt), for validating yawast's XML checks: XPath, XML injection, XInclude,
XSLT, and XXE. Run it only in the lab's network, on 127.0.0.1."""
import html
import json

from flask import Flask, request
from lxml import etree

app = Flask(__name__)

USERS = etree.fromstring(b"<users><user><name>alice</name><email>alice@example.com</email></user>"
                         b"<user><name>bob</name><email>bob@example.com</email></user></users>")
STYLESHEET = ('<xsl:stylesheet version="1.0" xmlns:xsl="http://www.w3.org/1999/XSL/Transform">'
              '<xsl:output method="text"/><xsl:template match="/">{}</xsl:template></xsl:stylesheet>')
SAMPLE_XSL = STYLESHEET.format("Hello, <xsl:value-of select=\"/doc/name\"/>")


def page(title, body, status=200):
    return (f"<!doctype html><html><head><title>{html.escape(title)}</title></head><body><h1>{html.escape(title)}</h1>"
            f"{body}</body></html>", status)


def xq(s):
    """An XPath string literal for s (concat() when it holds both quotes)."""
    if "'" not in s:
        return f"'{s}'"
    if '"' not in s:
        return f'"{s}"'
    return "concat('" + s.replace("'", "', \"'\", '") + "')"


def xpath(v, safe):
    q = f"//user[name={xq(v)}]/email" if safe else f"//user[name='{v}']/email"
    return [e.text for e in USERS.xpath(q)]


def xmlinj(v, safe):
    doc = etree.fromstring(("<order><note>" + (html.escape(v) if safe else v) + "</note></order>").encode())
    return ["".join(doc.find("note").itertext())]


def xinclude(v, safe):
    doc = etree.fromstring(('<order xmlns:xi="http://www.w3.org/2001/XInclude"><note>' + (html.escape(v) if safe else v) +
                            "</note></order>").encode())
    etree.ElementTree(doc).xinclude()
    return ["".join(doc.find("note").itertext())]


def xslt(v, safe):
    xsl = STYLESHEET.format("Hello, " + (html.escape(v) if safe else v))
    out = etree.XSLT(etree.fromstring(xsl.encode()))(etree.fromstring(b"<doc><name>guest</name></doc>"))
    return [str(out)]


def xsltdoc(v, safe):
    if safe:
        v = SAMPLE_XSL  # only the application's own stylesheet
    out = etree.XSLT(etree.fromstring(v.encode()))(etree.fromstring(b"<doc><name>guest</name></doc>"))
    return [str(out)]


def xxe(body, safe):
    parser = etree.XMLParser(resolve_entities=not safe, no_network=True, load_dtd=not safe)
    doc = etree.fromstring(body, parser)
    return ["".join(doc.itertext())]


CASES = {"xpath": ("name", "alice", xpath), "xmlinj": ("note", "hello", xmlinj), "xinclude": ("note", "hello", xinclude),
         "xslt": ("greeting", "friend", xslt), "xsltdoc": ("xsl", SAMPLE_XSL, xsltdoc)}
MODES = ["error", "errors", "generic", "safe"]


def respond(case, mode, run):
    title = f"Python: {case} ({mode})"
    try:
        rows = run()
    except Exception as e:  # noqa: BLE001 - the error is what the page shows
        if mode in ("error", "errors"):
            return page(title, f"<pre>{html.escape(type(e).__module__ + '.' + type(e).__name__ + ': ' + str(e))}</pre>", 500)
        return page(title, "<p>An error occurred.</p>", 500)
    if mode == "errors":  # the result is used, not shown; errors are
        return page(title, "<p>Saved.</p>")
    return page(title, "<ul>" + "".join(f"<li>{html.escape(str(r))}</li>" for r in rows) + "</ul>")


@app.route("/python/<case>/<mode>", methods=["GET", "POST"])
def endpoint(case, mode):
    if mode not in MODES:
        return "not found", 404
    if case == "xxe":
        return respond(case, mode, lambda: xxe(request.get_data(), mode == "safe"))
    if case not in CASES:
        return "not found", 404
    name, default, fn = CASES[case]
    v = request.values.get(name, default)
    return respond(case, mode, lambda: fn(v, mode == "safe"))


@app.route("/python/")
def index():
    links, forms = [], []
    for case, (name, default, _) in CASES.items():
        for mode in MODES:
            if case == "xsltdoc":
                forms.append(f'<form method="post" action="/python/{case}/{mode}"><textarea name="xsl">{html.escape(default)}'
                             f'</textarea><button>Transform ({mode})</button></form>')
            else:
                links.append(f'<li><a href="/python/{case}/{mode}?{name}={default}">{case} / {mode}</a></li>')
    return page("Python XML lab", "<ul>" + "".join(links) + "</ul>" + "".join(forms) +
                '<p><a href="/python/openapi.json">API</a></p>')[0]


@app.route("/python/openapi.json")
def openapi():
    paths = {f"/xxe/{m}": {"post": {"operationId": f"xxe-{m}", "summary": "Order",
             "requestBody": {"required": True, "content": {"application/xml": {"schema": {
                 "type": "object", "xml": {"name": "order"},
                 "properties": {"item": {"type": "string", "example": "widget"}}}}}},
             "responses": {"200": {"description": "Order"}}}} for m in MODES}
    return app.response_class(json.dumps({"openapi": "3.0.3", "info": {"title": "Python XML lab", "version": "1"},
                                          "servers": [{"url": "/python"}], "paths": paths}), mimetype="application/json")


@app.route("/python/ready")
def ready():
    return "ready"


if __name__ == "__main__":
    app.run(host="0.0.0.0", port=8000, threaded=True)
