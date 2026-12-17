"""A gRPC server over mutual TLS (grpcio, client certificates required and
verified against the lab's CA), with reflection and a search with SQL
injection: the scan reaches it only with --client-cert. See README.md."""
import sqlite3
import threading
from concurrent import futures

import grpc
from grpc_reflection.v1alpha import reflection
import lab_pb2 as pb
import lab_pb2_grpc as rpc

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


class Items(rpc.ItemServiceServicer):
    def SearchItems(self, req, ctx):
        try:
            rows = db.execute(f"SELECT name FROM items WHERE name LIKE '%{req.query}%'").fetchall()
        except sqlite3.Error as e:
            ctx.abort(grpc.StatusCode.INTERNAL, f"database error: {e}")
        return pb.SearchReply(names=[r[0] for r in rows])


def read(p):
    with open(p, "rb") as f:
        return f.read()


server = grpc.server(futures.ThreadPoolExecutor(8))
rpc.add_ItemServiceServicer_to_server(Items(), server)
reflection.enable_server_reflection([pb.DESCRIPTOR.services_by_name["ItemService"].full_name, reflection.SERVICE_NAME], server)
creds = grpc.ssl_server_credentials([(read("/certs/server.key"), read("/certs/server.pem"))],
                                    root_certificates=read("/certs/ca.pem"), require_client_auth=True)
server.add_secure_port("0.0.0.0:50051", creds)
server.start()
server.wait_for_termination()
