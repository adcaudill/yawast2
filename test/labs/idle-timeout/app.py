"""A small sign-in app for the idle timeout lab: a form signs alice in
(password "lab-password"), and a session ends after IDLE seconds without
a request (0: never). /account is for signed-in users; / links to it and
to sign-out."""
import html, http.server, os, secrets, time, urllib.parse

IDLE = int(os.environ.get("IDLE", "0"))
sessions = {}  # id -> last request time


def session(handler):
    for part in handler.headers.get("Cookie", "").split(";"):
        k, _, v = part.strip().partition("=")
        if k == "sid" and v in sessions:
            if IDLE and time.time() - sessions[v] > IDLE:
                del sessions[v]
                return None
            sessions[v] = time.time()
            return v
    return None


class App(http.server.BaseHTTPRequestHandler):
    def page(self, body, status=200, headers=()):
        self.send_response(status)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        for k, v in headers:
            self.send_header(k, v)
        self.end_headers()
        self.wfile.write(f"<!doctype html><html><body>{body}</body></html>".encode())

    def do_GET(self):
        sid = session(self)
        path = urllib.parse.urlparse(self.path).path
        if path == "/login":
            return self.page('<h1>Sign in</h1><form method="post" action="/login"><input name="username">'
                             '<input type="password" name="password"><button>Sign in</button></form>')
        if path == "/logout":
            sessions.pop(sid, None)
            return self.page("", 302, [("Location", "/login")])
        if path == "/account":
            if not sid:
                return self.page("", 302, [("Location", "/login")])
            return self.page('<h1>Your account</h1><p>Signed in as alice.</p><a href="/logout">Sign out</a>')
        if sid:
            return self.page('<h1>Home</h1><a href="/account">Account</a> <a href="/logout">Sign out</a>')
        return self.page('<h1>Home</h1><a href="/login">Sign in</a>')

    def do_POST(self):
        n = int(self.headers.get("Content-Length", "0"))
        form = urllib.parse.parse_qs(self.rfile.read(n).decode())
        if form.get("username") == ["alice"] and form.get("password") == ["lab-password"]:
            sid = secrets.token_urlsafe(24)
            sessions[sid] = time.time()
            return self.page("", 302, [("Location", "/account"), ("Set-Cookie", f"sid={sid}; Path=/; HttpOnly")])
        return self.page("<p>Wrong user name or password.</p>" + html.escape(""), 200)

    def log_message(self, *args):
        pass


http.server.ThreadingHTTPServer(("", 80), App).serve_forever()
