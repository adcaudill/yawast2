# Python's http.server, as small applications use it: it frames a request
# body by Content-Length only, and doesn't read chunked bodies.
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer


class Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def answer(self, body):
        out = ("%s %s read %d bytes\n" % (self.command, self.path, len(body))).encode()
        self.send_response(200)
        self.send_header("Content-Type", "text/plain")
        self.send_header("Content-Length", str(len(out)))
        self.end_headers()
        self.wfile.write(out)

    def do_GET(self):
        self.answer(b"")

    def do_POST(self):
        self.answer(self.rfile.read(int(self.headers.get("Content-Length") or 0)))


ThreadingHTTPServer(("", 8000), Handler).serve_forever()
