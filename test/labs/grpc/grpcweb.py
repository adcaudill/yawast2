#!/usr/bin/env python3
"""A gRPC-Web service and the page that calls it, for http.grpc; see
README.md. The page's script calls lab.search.v1.SearchService/Search in
gRPC-Web's text form (base64), as grpc-web's generated clients do by
default. There's no reflection and no schema to give yawast: it learns the
call from the browser and tests its fields without one. The search has SQL
injection; CORS echoes any origin, with credentials. VULN=0 fixes both.
"""
import base64, os, sqlite3, struct, threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

VULN = os.environ.get("VULN", "1") == "1"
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
db.execute("CREATE TABLE products (name TEXT, price TEXT)")
db.executemany("INSERT INTO products VALUES (?, ?)", [("espresso", "3.00"), ("latte", "4.50"), ("cold brew", "4.00")])

PAGE = """<!doctype html><html><head><title>Coffee search</title></head><body>
<h1>Coffee search</h1><ul id="out"></ul>
<script>
// A gRPC-Web call, written out: field 1 (query) of SearchRequest, framed,
// in base64 (application/grpc-web-text).
function call(query) {
  const q = new TextEncoder().encode(query);
  const msg = new Uint8Array([0x0a, q.length, ...q]);
  const frame = new Uint8Array(5 + msg.length);
  new DataView(frame.buffer).setUint32(1, msg.length);
  frame.set(msg, 5);
  return fetch('/lab.search.v1.SearchService/Search', {
    method: 'POST',
    headers: {'Content-Type': 'application/grpc-web-text', 'X-Grpc-Web': '1', 'Accept': 'application/grpc-web-text'},
    body: btoa(String.fromCharCode(...frame)),
  }).then(r => r.text());
}
call('latte').then(t => { document.getElementById('out').textContent = t; });
</script></body></html>"""


def varint(n):
    out = bytearray()
    while True:
        b = n & 0x7F
        n >>= 7
        out.append(b | (0x80 if n else 0))
        if not n:
            return bytes(out)


def field1(msg):
    """Field 1 (a string) of a message, or ''."""
    i = 0
    while i < len(msg):
        key, i = msg[i], i + 1
        if key & 7 == 2:
            n, shift = 0, 0
            while True:
                b = msg[i]; i += 1
                n |= (b & 0x7F) << shift; shift += 7
                if not b & 0x80:
                    break
            if key >> 3 == 1:
                return msg[i:i + n].decode("utf-8", "replace")
            i += n
        else:
            return ""
    return ""


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass

    def cors(self):
        origin = self.headers.get("Origin")
        if VULN and origin:
            self.send_header("Access-Control-Allow-Origin", origin)
            self.send_header("Access-Control-Allow-Credentials", "true")
            self.send_header("Access-Control-Allow-Headers", "content-type,x-grpc-web,x-user-agent,authorization")
            self.send_header("Access-Control-Expose-Headers", "grpc-status,grpc-message")

    def do_OPTIONS(self):
        self.send_response(204)
        self.cors()
        self.end_headers()

    def do_GET(self):
        body = PAGE.encode() if self.path == "/" else b"not found"
        self.send_response(200 if self.path == "/" else 404)
        self.send_header("Content-Type", "text/html" if self.path == "/" else "text/plain")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_POST(self):
        raw = self.rfile.read(int(self.headers.get("Content-Length") or 0))
        ct = self.headers.get("Content-Type", "")
        text = ct.startswith("application/grpc-web-text")
        if not ct.startswith("application/grpc-web"):
            self.send_response(415)
            self.end_headers()
            return
        body = base64.b64decode(raw) if text else raw
        status, message, out = 12, "unknown service", b""
        if self.path == "/lab.search.v1.SearchService/Search" and len(body) >= 5:
            query = field1(body[5:5 + struct.unpack(">I", body[1:5])[0]])
            try:
                if VULN:
                    rows = db.execute(f"SELECT name, price FROM products WHERE name LIKE '%{query}%'").fetchall()
                else:
                    rows = db.execute("SELECT name, price FROM products WHERE name LIKE ?", (f"%{query}%",)).fetchall()
                result = ", ".join(f"{n} ${p}" for n, p in rows) or "no products"
                enc = result.encode()
                out = b"\x0a" + varint(len(enc)) + enc
                status, message = 0, ""
            except sqlite3.Error as e:
                status, message = 13, (f"database error: {e}" if VULN else "internal error")
        frames = b""
        if status == 0:
            frames += b"\x00" + struct.pack(">I", len(out)) + out
        trailer = f"grpc-status: {status}\r\ngrpc-message: {message}\r\n".encode()
        frames += b"\x80" + struct.pack(">I", len(trailer)) + trailer
        data = base64.b64encode(frames) if text else frames
        self.send_response(200)
        self.send_header("Content-Type", "application/grpc-web-text+proto" if text else "application/grpc-web+proto")
        self.send_header("Content-Length", str(len(data)))
        self.cors()
        self.end_headers()
        self.wfile.write(data)


if __name__ == "__main__":
    ThreadingHTTPServer(("0.0.0.0", int(os.environ.get("PORT", "80"))), Handler).serve_forever()
