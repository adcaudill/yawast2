#!/usr/bin/env python3
"""A JSON-RPC 2.0 service and a page that calls it, for http.jsonrpc and the
injection checks; see README.md. VULN=1 (default):

  - an OpenRPC document (rpc.discover) of notes.search (SQL injection),
    docs.read (path traversal), net.lookup (command injection), notes.add
    (a write), notes.delete (destructive), account.getProfile, auth.login;
  - account.getProfile wants a bearer token, but takes any (the others need
    none at all);
  - errors carry the Python traceback in error.data;
  - batches of any size, beside auth.login;
  - CORS that echoes any origin;
  - a page whose script calls reports.lookup, which the document leaves out
    (SQL injection), learned in the browser.

VULN=0: every method wants the exact token, no document, no batches,
generic errors, no CORS, safe methods. Calls of notes.add and notes.delete
are counted at /calls.
"""
import json, os, sqlite3, subprocess, threading, traceback
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

VULN = os.environ.get("VULN", "1") == "1"
TOKEN = "Bearer lab-token"
calls = {"notes.add": 0, "notes.delete": 0}
DOCS = os.environ.get("DOCS_DIR", "/srv/docs")
os.makedirs(DOCS, exist_ok=True)
with open(os.path.join(DOCS, "guide.txt"), "w") as f:
    f.write("The guide.\n")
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
db.execute("CREATE TABLE notes (id TEXT, title TEXT)")
db.executemany("INSERT INTO notes VALUES (?, ?)", [("1", "welcome"), ("2", "todo")])
db.execute("CREATE TABLE reports (name TEXT, total TEXT)")
db.executemany("INSERT INTO reports VALUES (?, ?)", [("quarterly", "12"), ("yearly", "48")])


class RPCError(Exception):
    def __init__(self, code, message):
        super().__init__(message)
        self.code, self.message = code, message


def q(sql_vuln, sql_safe, value):
    if VULN:
        return db.execute(sql_vuln.format(value)).fetchall()
    return db.execute(sql_safe, (value,)).fetchall()


def notes_search(p, auth):
    return [{"id": i, "title": t} for i, t in q("SELECT id, title FROM notes WHERE title LIKE '%{}%'",
                                                "SELECT id, title FROM notes WHERE title LIKE '%' || ? || '%'", p["query"])]


def reports_lookup(p, auth):
    return [{"name": n, "total": t} for n, t in q("SELECT name, total FROM reports WHERE name LIKE '%{}%'",
                                                  "SELECT name, total FROM reports WHERE name LIKE '%' || ? || '%'", p["term"])]


def docs_read(p, auth):
    full = os.path.normpath(os.path.join(DOCS, p["path"]))
    if not VULN and not full.startswith(DOCS + "/"):
        raise RPCError(-32602, "no such document")
    with open(full) as f:
        return f.read(4096)


def net_lookup(p, auth):
    cmd = f"getent hosts {p['host']}" if VULN else ["getent", "hosts", p["host"]]
    out = subprocess.run(cmd, shell=VULN, capture_output=True, text=True, timeout=10)
    return out.stdout or "unknown host"


def notes_add(p, auth):
    calls["notes.add"] += 1
    return {"id": "3", "title": p["title"]}


def notes_delete(p, auth):
    calls["notes.delete"] += 1
    return True


def account_profile(p, auth):
    ok = auth.startswith("Bearer ") if VULN else auth == TOKEN
    if not ok:
        raise RPCError(-32001, "Unauthorized: a valid token is required")
    return {"user": "alice", "email": "alice@lab.test"}


def auth_login(p, auth):
    return {"ok": p.get("password") == "correct horse"}


METHODS = {"notes.search": (notes_search, [("query", "string")]), "docs.read": (docs_read, [("path", "string")]),
           "net.lookup": (net_lookup, [("host", "string")]), "notes.add": (notes_add, [("title", "string")]),
           "notes.delete": (notes_delete, [("id", "string")]), "account.getProfile": (account_profile, []),
           "auth.login": (auth_login, [("username", "string"), ("password", "string")])}
HIDDEN = {"reports.lookup": reports_lookup}


def openrpc():
    return {"openrpc": "1.2.6", "info": {"title": "Notes", "version": "1.0"},
            "methods": [{"name": n, "paramStructure": "by-name",
                         "params": [{"name": a, "required": True, "schema": {"type": t}} for a, t in args], "result": {"name": "result", "schema": {}}}
                        for n, (_, args) in METHODS.items()]}


def handle(msg, auth):
    if not isinstance(msg, dict) or msg.get("jsonrpc") != "2.0" or "method" not in msg:
        return {"jsonrpc": "2.0", "id": None, "error": {"code": -32600, "message": "Invalid Request"}}
    mid, name, params = msg.get("id"), msg["method"], msg.get("params") or {}
    try:
        if not VULN and auth != TOKEN:
            raise RPCError(-32001, "Unauthorized")
        if name == "rpc.discover" and VULN:
            result = openrpc()
        elif name in METHODS:
            result = METHODS[name][0](params, auth)
        elif name in HIDDEN:
            result = HIDDEN[name](params, auth)
        else:
            raise RPCError(-32601, "Method not found")
        return {"jsonrpc": "2.0", "id": mid, "result": result}
    except RPCError as e:
        return {"jsonrpc": "2.0", "id": mid, "error": {"code": e.code, "message": e.message}}
    except Exception as e:
        err = {"code": -32603, "message": "Internal error"}
        if VULN:
            err["data"] = "".join(traceback.format_exception(e))
        return {"jsonrpc": "2.0", "id": mid, "error": err}


PAGE = """<!doctype html><html><head><title>Reports</title></head><body><div id="app"></div>
<script type="module">
// A single-page app: it draws the page from what reports.lookup returns.
const r = await fetch('/rpc', {method: 'POST', headers: {'Content-Type': 'application/json', 'Authorization': 'Bearer lab-token'},
  body: JSON.stringify({jsonrpc: '2.0', id: 7, method: 'reports.lookup', params: {term: 'quarterly'}})});
const j = await r.json();
document.getElementById('app').textContent = 'Reports: ' + JSON.stringify(j.result);
</script></body></html>"""


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass

    def send(self, status, body, ctype="application/json"):
        data = body if isinstance(body, bytes) else json.dumps(body).encode()
        self.send_response(status)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(data)))
        if VULN and self.headers.get("Origin"):
            self.send_header("Access-Control-Allow-Origin", self.headers["Origin"])
            self.send_header("Access-Control-Allow-Headers", "content-type,authorization")
        self.end_headers()
        self.wfile.write(data)

    def do_OPTIONS(self):
        self.send(204, b"")

    def do_GET(self):
        if self.path == "/calls":
            return self.send(200, calls)
        if self.path == "/":
            return self.send(200, PAGE.encode(), "text/html")
        self.send(404, b"not found", "text/plain")

    def do_POST(self):
        if self.path != "/rpc":
            return self.send(404, b"not found", "text/plain")
        try:
            msg = json.loads(self.rfile.read(int(self.headers.get("Content-Length") or 0)))
        except ValueError:
            return self.send(200, {"jsonrpc": "2.0", "id": None, "error": {"code": -32700, "message": "Parse error"}})
        auth = self.headers.get("Authorization", "")
        if isinstance(msg, list):
            if not VULN:
                return self.send(200, {"jsonrpc": "2.0", "id": None, "error": {"code": -32600, "message": "batches are not accepted"}})
            return self.send(200, [handle(m, auth) for m in msg])
        self.send(200, handle(msg, auth))


if __name__ == "__main__":
    ThreadingHTTPServer(("0.0.0.0", int(os.environ.get("PORT", "80"))), Handler).serve_forever()
