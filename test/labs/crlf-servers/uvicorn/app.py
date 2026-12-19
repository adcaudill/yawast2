# An ASGI app (no framework) that sends the visitor on to ?next=, as
# sign-in pages do. uvicorn before 0.11.7 wrote header values with line
# breaks as given (CVE-2020-7695).
from urllib.parse import parse_qs


async def app(scope, receive, send):
    path = scope["path"]
    status, headers, body = 404, [(b"content-type", b"text/plain")], b"Not found"
    if path == "/":
        status, headers = 200, [(b"content-type", b"text/html")]
        body = b'<html><body><a href="/go?next=/home">Continue</a></body></html>'
    elif path == "/home":
        status, headers, body = 200, [(b"content-type", b"text/html")], b"<html><body>Home</body></html>"
    elif path == "/go":
        nxt = parse_qs(scope["query_string"].decode("latin-1")).get("next", ["/"])[0]
        status, headers, body = 302, [(b"location", nxt.encode("latin-1")), (b"content-type", b"text/html")], b"Redirecting"
    await send({"type": "http.response.start", "status": status, "headers": headers})
    await send({"type": "http.response.body", "body": body})
