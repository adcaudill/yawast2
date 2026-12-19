# A Bottle app that greets a returning visitor by a cookie, served by
# Bottle's default server (wsgiref). Bottle parses the Cookie header with
# Python's http.cookies, whose unquoting was quadratic over backslash
# escapes in a quoted value before 3.12.6, 3.11.10, 3.10.15 and 3.9.20
# (CVE-2024-7592).
import sys
from bottle import request, response, route, run


@route("/")
def home():
    name = request.get_cookie("name") or "visitor"
    response.set_cookie("seen", "1")
    return "<!doctype html><title>Cookies: Python %s</title><h1>Hello, %s</h1>" % (sys.version.split()[0], name)


run(host="0.0.0.0", port=8000, quiet=True)
