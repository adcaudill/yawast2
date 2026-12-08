# A WSGI app that echoes what it read: the method, the path, and the body's length.
def app(environ, start_response):
    body = environ["wsgi.input"].read()
    out = ("%s %s read %d bytes\n" % (environ["REQUEST_METHOD"], environ["PATH_INFO"], len(body))).encode()
    start_response("200 OK", [("Content-Type", "text/plain"), ("Content-Length", str(len(out)))])
    return [out]
