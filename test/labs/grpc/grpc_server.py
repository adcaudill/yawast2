"""gRPC servers built with grpcio, for http.grpc and the injection checks;
see README.md. VARIANT picks one:

  vulnerable  cleartext (h2c), server reflection, health, and channelz; an
              authentication interceptor that checks only unary calls (so
              WatchNotes, a stream, answers anyone); AdminService takes any
              bearer token; SQL injection, path traversal, command
              injection, and SSRF in NotesService's fields; errors with
              stack traces; messages up to 64 MiB taken. Calls of CreateNote (a write) and DeleteNote
              (destructive) are counted at :8080/calls.
  fixed       TLS, no reflection or channelz, every call (unary and
              streaming) checked for the exact token, safe methods, generic
              errors.
"""
import datetime, http.server, json, os, sqlite3, subprocess, threading, traceback, urllib.request
from concurrent import futures

import grpc
from grpc_health.v1 import health, health_pb2_grpc
import lab_pb2 as pb
import lab_pb2_grpc as rpc

VULN = os.environ.get("VARIANT", "vulnerable") != "fixed"
TOKEN = "Bearer lab-token"
calls = {"CreateNote": 0, "DeleteNote": 0}
DOCS = os.environ.get("DOCS_DIR", "/srv/docs")
os.makedirs(DOCS, exist_ok=True)
with open(os.path.join(DOCS, "readme.txt"), "w") as f:
    f.write("Attachments live here.\n")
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
db.execute("CREATE TABLE notes (id TEXT, title TEXT, body TEXT)")
db.executemany("INSERT INTO notes VALUES (?, ?, ?)", [("1", "welcome", "Hello."), ("2", "todo", "Ship it.")])


def fail(ctx, e):
    if VULN:  # the whole traceback, as a debug build sends it
        ctx.abort(grpc.StatusCode.INTERNAL, "".join(traceback.format_exception(e)))
    ctx.abort(grpc.StatusCode.INTERNAL, "internal error")


class Notes(rpc.NotesServiceServicer):
    def GetNote(self, req, ctx):
        row = db.execute("SELECT id, title, body FROM notes WHERE id = ?", (req.id,)).fetchone()
        if not row:
            ctx.abort(grpc.StatusCode.NOT_FOUND, "no such note")
        return pb.Note(id=row[0], title=row[1], body=row[2])

    def SearchNotes(self, req, ctx):
        try:
            if VULN:
                rows = db.execute(f"SELECT id, title, body FROM notes WHERE title LIKE '%{req.query}%'").fetchall()
            else:
                rows = db.execute("SELECT id, title, body FROM notes WHERE title LIKE ?", (f"%{req.query}%",)).fetchall()
        except Exception as e:
            fail(ctx, e)
        return pb.SearchNotesResponse(notes=[pb.Note(id=r[0], title=r[1], body=r[2]) for r in rows])

    def ReadAttachment(self, req, ctx):
        full = os.path.normpath(os.path.join(DOCS, req.path))
        if not VULN and not full.startswith(DOCS + "/"):
            ctx.abort(grpc.StatusCode.NOT_FOUND, "no such attachment")
        try:
            with open(full) as f:
                return pb.ReadAttachmentResponse(content=f.read(4096))
        except OSError:
            ctx.abort(grpc.StatusCode.NOT_FOUND, "no such attachment")

    def PingHost(self, req, ctx):
        if VULN:
            out = subprocess.run(f"getent hosts {req.host}", shell=True, capture_output=True, text=True, timeout=10)
        else:
            out = subprocess.run(["getent", "hosts", req.host], capture_output=True, text=True, timeout=10)
        return pb.PingHostResponse(output=out.stdout or "unknown host")

    def FetchPreview(self, req, ctx):
        if not VULN and not req.url.startswith("https://example.com/"):
            ctx.abort(grpc.StatusCode.INVALID_ARGUMENT, "only example.com")
        try:
            with urllib.request.urlopen(req.url, timeout=5) as r:
                return pb.FetchPreviewResponse(text=r.read(4096).decode("utf-8", "replace"))
        except Exception as e:
            return pb.FetchPreviewResponse(text=f"error: {e}")

    def CreateNote(self, req, ctx):
        calls["CreateNote"] += 1
        return req.note

    def DeleteNote(self, req, ctx):
        calls["DeleteNote"] += 1
        return pb.Empty()

    def WatchNotes(self, req, ctx):
        for row in db.execute("SELECT id, title, body FROM notes").fetchall():
            yield pb.Note(id=row[0], title=row[1], body=row[2])


class Admin(rpc.AdminServiceServicer):
    def GetStats(self, req, ctx):
        return pb.Stats(notes=2, version="1.4.2")


class Auth(grpc.ServerInterceptor):
    """Checks the authorization metadata. The vulnerable variant checks only
    unary calls (streams pass), and takes any bearer token for AdminService."""

    def intercept_service(self, continuation, details):
        method = details.method
        if method.startswith(("/grpc.", "/lab.v1.Public")):
            return continuation(details)
        auth = dict(details.invocation_metadata).get("authorization", "")
        handler = continuation(details)
        if handler is None:
            return None
        if VULN and not handler.unary_unary:
            return handler  # streams aren't checked
        ok = auth.startswith("Bearer ") if VULN and method.startswith("/lab.v1.AdminService/") else auth == TOKEN
        if ok:
            return handler

        def deny(req, ctx):
            ctx.abort(grpc.StatusCode.UNAUTHENTICATED, "missing or invalid token")

        if handler.unary_unary:
            return grpc.unary_unary_rpc_method_handler(deny, handler.request_deserializer, handler.response_serializer)
        return grpc.unary_stream_rpc_method_handler(deny, handler.request_deserializer, handler.response_serializer)


def counters():
    class H(http.server.BaseHTTPRequestHandler):
        def log_message(self, *a):
            pass

        def do_GET(self):
            body = json.dumps(calls).encode()
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.end_headers()
            self.wfile.write(body)

    http.server.ThreadingHTTPServer(("0.0.0.0", 8080), H).serve_forever()


def tls():
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import ec
    from cryptography.x509.oid import NameOID
    key = ec.generate_private_key(ec.SECP256R1())
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "localhost")])
    now = datetime.datetime.now(datetime.timezone.utc)
    cert = (x509.CertificateBuilder().subject_name(name).issuer_name(name).public_key(key.public_key())
            .serial_number(x509.random_serial_number()).not_valid_before(now).not_valid_after(now + datetime.timedelta(days=30))
            .add_extension(x509.SubjectAlternativeName([x509.DNSName("localhost")]), critical=False).sign(key, hashes.SHA256()))
    pem = key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption())
    return grpc.ssl_server_credentials([(pem, cert.public_bytes(serialization.Encoding.PEM))])


def main():
    threading.Thread(target=counters, daemon=True).start()
    # The vulnerable variant takes messages up to 64 MiB (the default is 4).
    opts = [("grpc.max_receive_message_length", 64 << 20)] if VULN else []
    server = grpc.server(futures.ThreadPoolExecutor(16), interceptors=[Auth()], options=opts)
    rpc.add_NotesServiceServicer_to_server(Notes(), server)
    rpc.add_AdminServiceServicer_to_server(Admin(), server)
    health_pb2_grpc.add_HealthServicer_to_server(health.HealthServicer(), server)
    names = [pb.DESCRIPTOR.services_by_name["NotesService"].full_name, pb.DESCRIPTOR.services_by_name["AdminService"].full_name,
             health.SERVICE_NAME]
    if VULN:
        from grpc_reflection.v1alpha import reflection
        from grpc_channelz.v1 import channelz
        channelz.add_channelz_servicer(server)
        reflection.enable_server_reflection(names + [reflection.SERVICE_NAME], server)
        server.add_insecure_port("0.0.0.0:50051")
    else:
        server.add_secure_port("0.0.0.0:50051", tls())
    server.start()
    server.wait_for_termination()


if __name__ == "__main__":
    main()
