"""The page behind each kind of HTTP authentication: an index linking to
/search, which reflects q unescaped (something for a signed-in scan to
find). Run as python app.py (plain, behind Apache) or python app.py ntlm
(its own NTLM authentication, with pyspnego as the acceptor: each
connection is authenticated by its handshake, as IIS does).
"""
import base64
import os
import sys
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlparse

NTLM = len(sys.argv) > 1 and sys.argv[1] == "ntlm"
if NTLM:
    import spnego

handshakes = 0


class Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"  # keep-alive: NTLM authenticates the connection

    def setup(self):
        super().setup()
        self.ctx = None
        self.authed = False

    def log_message(self, fmt, *args):
        sys.stderr.write("%s %s\n" % (self.address_string(), fmt % args))

    def send(self, code, body, headers=()):
        data = body.encode()
        self.send_response(code)
        for k, v in headers:
            self.send_header(k, v)
        self.send_header("Content-Type", "text/html" if code == 200 else "text/plain")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def ntlm(self):
        """Returns True when the connection is authenticated; otherwise it
        has answered with the next 401."""
        global handshakes
        auth = self.headers.get("Authorization", "")
        scheme, _, token = auth.partition(" ")
        if self.authed and not auth:
            return True
        if scheme.lower() not in ("ntlm", "negotiate") or not token:
            self.send(401, "sign in\n", [("WWW-Authenticate", "NTLM")])
            return False
        if self.ctx is None or token.startswith("TlRMTVNTUAABAAAA"):  # a new handshake
            self.ctx = spnego.server(protocol="ntlm")
            handshakes += 1
        out = self.ctx.step(base64.b64decode(token))
        if self.ctx.complete:
            self.authed = True
            return True
        self.send(401, "continue\n", [("WWW-Authenticate", "NTLM " + base64.b64encode(out).decode())])
        return False

    def do_GET(self):
        length = int(self.headers.get("Content-Length") or 0)
        if length:
            self.rfile.read(length)
        if NTLM:
            try:
                if not self.ntlm():
                    return
            except Exception as e:  # a wrong password ends the handshake with an error
                self.ctx, self.authed = None, False
                self.send(401, "refused: %s\n" % type(e).__name__, [("WWW-Authenticate", "NTLM")])
                return
        u = urlparse(self.path)
        if u.path.rstrip("/") in ("", "/"):
            self.send(200, '<html><body><h1>Reports</h1><a href="search?q=sales">Search</a></body></html>')
        elif u.path.endswith("/search"):
            q = parse_qs(u.query).get("q", [""])[0]
            self.send(200, "<html><body><p>Results for %s</p></body></html>" % q)  # reflected unescaped, on purpose
        elif u.path == "/stats" or u.path.endswith("/stats"):
            self.send(200, '{"handshakes": %d}' % handshakes)
        else:
            self.send(404, "not found\n")

    do_POST = do_GET


ThreadingHTTPServer(("0.0.0.0", 8000), Handler).serve_forever()
