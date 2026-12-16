"""The back end: HTTP/1.1 with keep-alive, reading each request's body (by
Content-Length) before answering, as an application does. / is 200; any
other path is 404 and names the path."""
import http.server


class App(http.server.BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def answer(self):
        n = int(self.headers.get("Content-Length") or 0)
        if n:
            self.rfile.read(n)
        path = self.path.split("?")[0]
        status, body = (200, b"home\n") if path == "/" else (404, b"not found: " + path.encode() + b"\n")
        self.send_response(status)
        self.send_header("Content-Type", "text/plain")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)
        # Each request with its connection (Varnish's port), to show which
        # requests shared one (docker compose logs app).
        print(self.client_address[1], self.command, self.path, status, flush=True)

    do_GET = do_POST = answer

    def log_message(self, *args):
        pass  # answer() prints its own line


http.server.ThreadingHTTPServer(("", 80), App).serve_forever()
