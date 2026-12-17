#!/usr/bin/env python3
"""A SAML service provider built with OneLogin's python3-saml (strict, signed
assertions wanted), recording the assertions it has taken: the lab's
reference for what auth.saml must not report. See README.md."""
import json, os, secrets, urllib.parse
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from onelogin.saml2.auth import OneLogin_Saml2_Auth

PUBLIC = os.environ.get("SP_URL", "http://127.0.0.1:9737")
IDP = os.environ.get("IDP_URL", "http://127.0.0.1:9731")
IDP_CERT = "".join(l for l in open(os.environ.get("IDP_CERT", "idp.crt")).read().splitlines() if "CERTIFICATE" not in l)
SETTINGS = {
    "strict": True, "debug": False,
    "sp": {"entityId": PUBLIC + "/metadata", "assertionConsumerService": {"url": PUBLIC + "/acs",
           "binding": "urn:oasis:names:tc:SAML:2.0:bindings:HTTP-POST"},
           "NameIDFormat": "urn:oasis:names:tc:SAML:1.1:nameid-format:emailAddress"},
    "idp": {"entityId": IDP + "/metadata", "singleSignOnService": {"url": IDP + "/sso",
            "binding": "urn:oasis:names:tc:SAML:2.0:bindings:HTTP-Redirect"}, "x509cert": IDP_CERT},
    "security": {"wantAssertionsSigned": True, "wantMessagesSigned": False, "rejectDeprecatedAlgorithm": True},
}
SESSIONS, USED = {}, set()
STATS = {"acs_posts": 0, "signins": 0}  # GET /stats: validate.py checks the forgeries arrived


class H(BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass

    def req(self, post=None):
        u = urllib.parse.urlparse(self.path)
        host = urllib.parse.urlparse(PUBLIC)
        return {"https": "off", "http_host": host.hostname, "server_port": str(host.port or 80), "script_name": u.path,
                "get_data": dict(urllib.parse.parse_qsl(u.query)), "post_data": post or {}}

    def send(self, status, body, headers=None):
        b = body.encode()
        self.send_response(status)
        self.send_header("Content-Type", "text/html")
        self.send_header("Content-Length", str(len(b)))
        for k, v in (headers or {}).items():
            self.send_header(k, v)
        self.end_headers()
        self.wfile.write(b)

    def do_GET(self):
        path = urllib.parse.urlparse(self.path).path
        if path == "/":
            cookies = dict(c.strip().split("=", 1) for c in (self.headers.get("Cookie") or "").split(";") if "=" in c)
            who = SESSIONS.get(cookies.get("sp_session", ""))
            if who:
                return self.send(200, f"<h1>Notes</h1><p>Signed in as <b id=who>{who}</b>. <a href='/logout'>Sign out</a></p>")
            return self.send(200, "<h1>Notes</h1><p>Not signed in. <a href='/login'>Sign in</a></p>")
        if path == "/login":
            return self.send(302, "", {"Location": OneLogin_Saml2_Auth(self.req(), SETTINGS).login(return_to="/")})
        if path == "/stats":
            return self.send(200, json.dumps(STATS), {"Content-Type": "application/json"})
        if path == "/logout":
            return self.send(302, "", {"Location": "/", "Set-Cookie": "sp_session=; Max-Age=0; Path=/"})
        self.send(404, "not found")

    def do_POST(self):
        if self.path != "/acs":
            return self.send(404, "not found")
        STATS["acs_posts"] += 1
        post = dict(urllib.parse.parse_qsl(self.rfile.read(int(self.headers.get("Content-Length") or 0)).decode()))
        auth = OneLogin_Saml2_Auth(self.req(post), SETTINGS)
        try:
            auth.process_response()
        except Exception as e:
            return self.send(403, f"<p>Sign-in refused: {e}</p>")
        aid = auth.get_last_assertion_id()
        if auth.get_errors() or not auth.is_authenticated() or aid in USED:
            return self.send(403, f"<p>Sign-in refused: {auth.get_last_error_reason() or 'assertion already used'}</p>")
        USED.add(aid)
        STATS["signins"] += 1
        sid = secrets.token_hex(16)
        SESSIONS[sid] = auth.get_nameid()
        self.send(302, "", {"Location": "/", "Set-Cookie": f"sp_session={sid}; Path=/; HttpOnly"})


if __name__ == "__main__":
    ThreadingHTTPServer(("0.0.0.0", int(os.environ.get("PORT", "80"))), H).serve_forever()
