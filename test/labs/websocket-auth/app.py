"""A small site whose page opens three WebSockets, for the websocket-auth
lab: sign in as alice@example.com / lab-password-123, then /app opens

- /ws/notify, by the session cookie: VULN takes any cookie of the right
  form (an HMAC-signed session ID), ended sessions too, and sends the
  account's password hash in its greeting; done right, it looks the
  session up, and sends no hash.
- /ws/feed: VULN takes a token in its URL (?access_token=) and any token at
  all; done right, the token in its first message, checked.
- /ws/inbox: the token in its first message; VULN never checks it; done
  right, it does.

Every socket checks the Origin. Sessions end at /logout.
"""
import base64, hashlib, hmac, html, http.server, json, os, secrets, struct, threading, urllib.parse

VULN = os.environ.get("VULN") == "1"
KEY = b"lab-signing-key"
EMAIL, PASSWORD = "alice@example.com", "lab-password-123"
HASH = "$2b$12$Lab0nly0Hash0Not0Real0abcdefghijklmnopqrstu"
lock = threading.Lock()
sessions = set()   # live session IDs
tokens = {}        # API token -> email


def sign(sid):
    return sid + "." + hmac.new(KEY, sid.encode(), hashlib.sha256).hexdigest()[:24]


def signed_ok(cookie):
    sid, _, mac = cookie.rpartition(".")
    return bool(sid) and hmac.compare_digest(sign(sid), cookie)


class App(http.server.BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def send(self, status, body, headers=()):
        b = body.encode()
        self.send_response(status)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(b)))
        for k, v in headers:
            self.send_header(k, v)
        self.end_headers()
        self.wfile.write(b)

    def cookie(self):
        for part in self.headers.get("Cookie", "").split(";"):
            k, _, v = part.strip().partition("=")
            if k == "sid":
                return v
        return ""

    def user(self):
        c = self.cookie()
        if not signed_ok(c):
            return None
        with lock:
            return EMAIL if VULN or c.rpartition(".")[0] in sessions else None  # VULN: the signature alone

    def live_user(self):
        c = self.cookie()
        with lock:
            return EMAIL if signed_ok(c) and c.rpartition(".")[0] in sessions else None

    # --- WebSockets (RFC 6455, text frames) ---
    def upgrade(self):
        key = self.headers.get("Sec-WebSocket-Key", "")
        accept = base64.b64encode(hashlib.sha1((key + "258EAFA5-E914-47DA-95CA-C5AB0DC85B11").encode()).digest()).decode()
        self.wfile.write(("HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n"
                          f"Sec-WebSocket-Accept: {accept}\r\n\r\n").encode())
        self.wfile.flush()
        self.close_connection = True

    def ws_send(self, text):
        b = text.encode()
        n = len(b)
        head = bytes([0x81, n]) if n < 126 else bytes([0x81, 126]) + struct.pack(">H", n)
        self.wfile.write(head + b)
        self.wfile.flush()

    def ws_close(self, code):
        self.wfile.write(bytes([0x88, 2]) + struct.pack(">H", code))
        self.wfile.flush()

    def ws_read(self):
        h = self.rfile.read(2)
        if len(h) < 2:
            return None
        n = h[1] & 0x7F
        if n == 126:
            n = struct.unpack(">H", self.rfile.read(2))[0]
        elif n == 127:
            n = struct.unpack(">Q", self.rfile.read(8))[0]
        mask = self.rfile.read(4)
        data = bytes(b ^ mask[i % 4] for i, b in enumerate(self.rfile.read(n)))
        return None if h[0] & 0x0F == 8 else data.decode(errors="replace")

    def socket(self, path, query):
        if self.headers.get("Origin") != "http://" + self.headers.get("Host", ""):
            return self.send(403, "origin not allowed")
        self.upgrade()
        if path == "/ws/notify":
            who = self.user()
            hello = {"type": "hello", "user": {"email": who} if who else None}
            if who and VULN:
                hello["user"]["password_hash"] = HASH
            self.ws_send(json.dumps(hello))
        elif path == "/ws/feed":
            tok = query.get("access_token", [""])[0] if VULN else ""
            if not VULN:
                first = self.ws_read() or ""
                try:
                    tok = json.loads(first).get("token", "")
                except ValueError:
                    tok = ""
            ok = bool(tok) if VULN else tok in tokens
            if not ok:
                return self.ws_close(4401)
            self.ws_send(json.dumps({"type": "feed", "for": EMAIL, "items": ["Order 1 shipped"]}))
        elif path == "/ws/inbox":
            first = self.ws_read() or ""
            try:
                tok = json.loads(first).get("token", "")
            except ValueError:
                tok = ""
            if not VULN and tok not in tokens:
                return self.ws_close(4401)
            self.ws_send(json.dumps({"type": "inbox", "for": EMAIL, "messages": ["Welcome, Alice"]}))
        self.ws_read()  # until the client goes

    def do_GET(self):
        u = urllib.parse.urlparse(self.path)
        q = urllib.parse.parse_qs(u.query)
        if self.headers.get("Upgrade", "").lower() == "websocket":
            return self.socket(u.path, q)
        me = self.live_user()
        if u.path == "/":
            return self.send(200, '<html><body><a href="/login">Sign in</a> <a href="/app">App</a></body></html>')
        if u.path == "/login":
            return self.send(200, '<html><body><form method="post" action="/login"><input type="email" name="email">'
                                  '<input type="password" name="password"><button>Sign in</button></form></body></html>')
        if u.path == "/logout":
            with lock:
                sessions.discard(self.cookie().rpartition(".")[0])
            return self.send(303, "", [("Location", "/login"), ("Set-Cookie", "sid=; Path=/; Max-Age=0")])
        if u.path == "/app":
            if not me:
                return self.send(302, "", [("Location", "/login")])
            tok = secrets.token_urlsafe(24)
            with lock:
                tokens[tok] = EMAIL
            feed = (f'new WebSocket(base + "/ws/feed?access_token={tok}")' if VULN else
                    f'(() => {{ const s = new WebSocket(base + "/ws/feed"); s.onopen = () => s.send(JSON.stringify({{type: "auth", token: "{tok}"}})); return s; }})()')
            return self.send(200, f'''<html><body><h1>App</h1><p>Signed in as {html.escape(me)}</p><a href="/logout">Sign out</a>
<script>
const base = (location.protocol === "https:" ? "wss://" : "ws://") + location.host;
const notify = new WebSocket(base + "/ws/notify");
const feed = {feed};
const inbox = new WebSocket(base + "/ws/inbox");
inbox.onopen = () => inbox.send(JSON.stringify({{type: "auth", token: "{tok}"}}));
</script></body></html>''')
        self.send(404, "not found")

    def do_POST(self):
        n = int(self.headers.get("Content-Length") or 0)
        f = urllib.parse.parse_qs(self.rfile.read(n).decode())
        if f.get("email") == [EMAIL] and f.get("password") == [PASSWORD]:
            sid = secrets.token_urlsafe(16)
            with lock:
                sessions.add(sid)
            return self.send(303, "", [("Location", "/app"), ("Set-Cookie", f"sid={sign(sid)}; Path=/; HttpOnly; SameSite=Lax")])
        self.send(200, '<html><body><p>Wrong email or password.</p><form method="post" action="/login"><input type="email" name="email">'
                       '<input type="password" name="password"><button>Sign in</button></form></body></html>')

    def log_message(self, *args):
        pass


http.server.ThreadingHTTPServer(("", 80), App).serve_forever()
