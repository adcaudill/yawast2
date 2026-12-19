# A WSGI app that sends the visitor on to ?next=, as sign-in pages do.
# Gunicorn before 19.5.0 wrote header values with line breaks as given
# (CVE-2018-1000164).
from urllib.parse import parse_qs

def app(environ, start_response):
    path = environ.get("PATH_INFO", "/")
    if path == "/":
        start_response("200 OK", [("Content-Type", "text/html")])
        return [b'<html><body><a href="/go?next=/home">Continue</a></body></html>']
    if path == "/home":
        start_response("200 OK", [("Content-Type", "text/html")])
        return [b"<html><body>Home</body></html>"]
    if path == "/go":
        nxt = parse_qs(environ.get("QUERY_STRING", "")).get("next", ["/"])[0]
        start_response("302 Found", [("Location", nxt), ("Content-Type", "text/html")])
        return [b"Redirecting"]
    start_response("404 Not Found", [("Content-Type", "text/plain")])
    return [b"Not found"]
