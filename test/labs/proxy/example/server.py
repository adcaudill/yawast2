# Stands in for IANA's example domain and CERN's first website, by the
# Host asked for (and, with SITE_TITLE, for a site).
import os
from http.server import BaseHTTPRequestHandler, HTTPServer

TITLE = os.environ.get("SITE_TITLE", "Example Domain")
BODY = (f"<!doctype html><html><head><title>{TITLE}</title></head><body><div><h1>{TITLE}</h1>"
        "<p>This domain is for use in illustrative examples in documents.</p></div></body></html>")


CERN = ("<html><head></head><body><header><title>http://info.cern.ch</title></header>"
        "<h1>http://info.cern.ch - home of the first website</h1></body></html>")


class Handler(BaseHTTPRequestHandler):
    def do_GET(self):
        host = (self.headers.get("Host") or "").split(":")[0]
        body = CERN if host == "info.cern.ch" and "SITE_TITLE" not in os.environ else BODY
        self.send_response(200)
        self.send_header("Content-Type", "text/html")
        self.end_headers()
        self.wfile.write(body.encode())


HTTPServer(("0.0.0.0", 80), Handler).serve_forever()
