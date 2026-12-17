#!/usr/bin/env python3
"""The application behind the lab's nginx servers; see README.md. A sign-in
form (alice / lab-password-123), and a search (SQL injection) for signed-in
users only. MODE says what it does with the client certificate nginx saw:

  any       nothing (nginx requires and verifies it)
  presence  wants a certificate subject (X-Client-DN), whatever nginx's
            verification said: the mistake behind optional_no_ca
  verified  public pages for anyone; an admin page for a verified one
"""
import http.cookies, os, sqlite3, threading, urllib.parse
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

MODE = os.environ.get("MODE", "any")
_conn = sqlite3.connect(":memory:", check_same_thread=False)


class _Rows(list):
    def fetchall(self):
        return list(self)

    def fetchone(self):
        return self[0] if self else None


class _LockedDB:
    """One connection, many threads: sqlite3 isn't safe for both at once
    (concurrent queries return wrong rows or fail), so every query holds a
    lock."""
    lock = threading.Lock()

    def execute(self, *args):
        with self.lock:
            return _Rows(_conn.execute(*args).fetchall())

    def executemany(self, *args):
        with self.lock:
            _conn.executemany(*args)


db = _LockedDB()
db.execute("CREATE TABLE items (name TEXT)")
db.executemany("INSERT INTO items VALUES (?)", [("alpha",), ("beta",)])
SESSION = "s3ss10n-lab-0123456789"


class H(BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass

    def send(self, status, body, headers=None):
        b = body.encode()
        self.send_response(status)
        self.send_header("Content-Type", "text/html")
        self.send_header("Content-Length", str(len(b)))
        for k, v in (headers or {}).items():
            self.send_header(k, v)
        self.end_headers()
        self.wfile.write(b)

    def gate(self):
        dn, verify = self.headers.get("X-Client-DN", ""), self.headers.get("X-Client-Verify", "")
        if MODE == "presence" and not dn:
            self.send(403, "<p>A client certificate is required.</p>")
            return False
        self.verified = verify == "SUCCESS"
        return True

    def signed_in(self):
        c = http.cookies.SimpleCookie(self.headers.get("Cookie", ""))
        return "session" in c and c["session"].value == SESSION

    def do_GET(self):
        if not self.gate():
            return
        u = urllib.parse.urlparse(self.path)
        if u.path == "/":
            admin = '<a href="/admin">Admin</a>' if MODE == "verified" and self.verified else ""
            links = '<a href="/search?q=alpha">Search</a> <a href="/logout">Sign out</a>' if self.signed_in() else '<a href="/login">Sign in</a>'
            return self.send(200, f"<h1>Lab</h1><p>{links} {admin}</p>")
        if u.path == "/admin" and MODE == "verified":
            return self.send(200 if self.verified else 403, "<h1>Admin</h1>" if self.verified else "<p>forbidden</p>")
        if u.path == "/login":
            return self.send(200, '<form method="post" action="/login"><input name="username"><input type="password" name="password">'
                                  '<button type="submit">Sign in</button></form>')
        if u.path == "/search":
            if not self.signed_in():
                return self.send(302, "", {"Location": "/login"})
            q = urllib.parse.parse_qs(u.query).get("q", [""])[0]
            try:
                rows = db.execute(f"SELECT name FROM items WHERE name LIKE '%{q}%'").fetchall()
            except sqlite3.Error as e:
                return self.send(500, f"<p>database error: {e}</p>")
            return self.send(200, "<ul>" + "".join(f"<li>{r[0]}</li>" for r in rows) + "</ul>")
        if u.path == "/logout":
            return self.send(302, "", {"Location": "/", "Set-Cookie": "session=; Max-Age=0; Path=/"})
        self.send(404, "<p>not found</p>")

    def do_POST(self):
        if not self.gate():
            return
        form = urllib.parse.parse_qs(self.rfile.read(int(self.headers.get("Content-Length") or 0)).decode())
        if self.path == "/login" and form.get("username") == ["alice"] and form.get("password") == ["lab-password-123"]:
            return self.send(302, "", {"Location": "/", "Set-Cookie": f"session={SESSION}; Path=/; HttpOnly; Secure"})
        self.send(200, "<p>Sign-in failed.</p>" + '<form method="post" action="/login"><input name="username">'
                       '<input type="password" name="password"><button type="submit">Sign in</button></form>')


if __name__ == "__main__":
    ThreadingHTTPServer(("0.0.0.0", 8080), H).serve_forever()
