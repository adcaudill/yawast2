"""A small API that accepts only access tokens Keycloak issued to the
scanner client (signature from Keycloak's JWKS, expiry, and azp checked).
/orders reflects its q parameter unescaped: something for a signed-in scan
to find. /app/ is a single-page app over the same API: its shell and script
need no token, its API calls do, and its only link to /app/reports (which
reflects q too) comes from /app/api/menu. /stats says how many distinct tokens it has accepted and refused
(for the lab's README); it needs no token.
"""
import os
import threading

import jwt
from flask import Flask, request

app = Flask(__name__)
jwks = jwt.PyJWKClient(os.environ["JWKS_URL"])
lock = threading.Lock()
accepted, refused = set(), 0


def authorized():
    global refused
    auth = request.headers.get("Authorization", "")
    if not auth.startswith("Bearer "):
        return False
    token = auth[7:]
    try:
        key = jwks.get_signing_key_from_jwt(token)
        claims = jwt.decode(token, key.key, algorithms=["RS256"], options={"verify_aud": False})
    except jwt.PyJWTError:
        with lock:
            refused += 1
        return False
    if claims.get("azp") != "scanner":
        return False
    with lock:
        accepted.add(claims.get("jti") or token[-16:])
    return True


@app.before_request
def guard():
    # /stats, and the single-page app's shell and script, need no token;
    # the app's API calls do.
    if request.path in ("/stats", "/app/", "/app/app.js"):
        return None
    if not authorized():
        return "token required\n", 401, {"WWW-Authenticate": 'Bearer realm="lab"', "Content-Type": "text/plain"}
    return None


@app.get("/")
def index():
    return '<html><body><h1>Orders API</h1><a href="/orders?q=widgets">Orders</a> <a href="/profile">Profile</a></body></html>'


@app.get("/orders")
def orders():
    q = request.args.get("q", "")
    return f"<html><body><p>Results for {q}</p><p>none</p></body></html>"  # reflected unescaped, on purpose


@app.get("/profile")
def profile():
    return "<html><body><p>service account: scanner</p></body></html>"


@app.get("/app/")
def spa_shell():
    return '<html><head><script src="app.js" defer></script></head><body><div id="app"></div></body></html>'


@app.get("/app/app.js")
def spa_script():
    js = ('fetch("api/menu").then(r => r.json()).then(d => {document.getElementById("app").innerHTML = '
          'd.links.map(l => \'<a href="\' + l + \'">\' + l + \'</a>\').join(" ");});')
    return js, 200, {"Content-Type": "application/javascript"}


@app.get("/app/api/menu")
def spa_menu():
    return {"links": ["reports?q=quarterly"]}


@app.get("/app/reports")
def spa_reports():
    q = request.args.get("q", "")
    return f"<html><body><h2>Report</h2><p>{q}</p></body></html>"  # reflected unescaped, on purpose


@app.get("/stats")
def stats():
    with lock:
        return {"tokens_accepted": len(accepted), "refused": refused}


if __name__ == "__main__":
    app.run(host="0.0.0.0", port=8000, threaded=True)
