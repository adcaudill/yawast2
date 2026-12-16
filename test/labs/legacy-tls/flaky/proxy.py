"""A TCP proxy that closes some connections without a word, as badssl.com's
network path did: every fifth connection, and every third with a
ClientHello over 512 bytes (what post-quantum key shares need). The
pattern is fixed, so results repeat, and never drops more than two
connections in a row, so a client that retries a silent close gets
through. LISTEN and BACKEND are host:port."""
import os, socket, threading

listen_host, listen_port = os.environ.get("LISTEN", "0.0.0.0:8443").rsplit(":", 1)
backend = os.environ["BACKEND"].rsplit(":", 1)
count = 0
lock = threading.Lock()


def read_record(conn):
    head = b""
    while len(head) < 5:
        chunk = conn.recv(5 - len(head))
        if not chunk:
            return None
        head += chunk
    body, want = b"", int.from_bytes(head[3:5], "big")
    while len(body) < want:
        chunk = conn.recv(want - len(body))
        if not chunk:
            return None
        body += chunk
    return head + body


def pipe(src, dst):
    try:
        while data := src.recv(65536):
            dst.sendall(data)
    except OSError:
        pass
    finally:
        for s in (src, dst):
            try:
                s.shutdown(socket.SHUT_RDWR)
            except OSError:
                pass


def handle(conn):
    global count
    with lock:
        count += 1
        n = count
    conn.settimeout(10)
    hello = read_record(conn)
    if hello is None:
        conn.close()
        return
    if n % 5 == 0 or (len(hello) > 512 and n % 3 == 0):
        conn.close()  # no alert, no reset: the connection just ends
        return
    up = socket.create_connection((backend[0], int(backend[1])), timeout=10)
    up.sendall(hello)
    conn.settimeout(None)
    up.settimeout(None)
    threading.Thread(target=pipe, args=(up, conn), daemon=True).start()
    pipe(conn, up)


server = socket.create_server((listen_host, int(listen_port)), reuse_port=True)
while True:
    c, _ = server.accept()
    threading.Thread(target=handle, args=(c,), daemon=True).start()
