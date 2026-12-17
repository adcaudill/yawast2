#!/usr/bin/env python3
"""A SAML 2.0 identity provider for the lab; see README.md. It answers an
AuthnRequest (HTTP-Redirect binding) with a sign-in form, then posts a
Response to the service provider's assertion consumer service (HTTP-POST
binding), its assertion signed (enveloped, exclusive C14N, RSA-SHA256) with
the key the service providers trust. The user is alice@lab.test /
alice-pass."""
import base64, datetime, html, os, secrets, urllib.parse, zlib
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from lxml import etree
from signxml import XMLSigner

PUBLIC = os.environ.get("IDP_URL", "http://127.0.0.1:9731")
ENTITY = PUBLIC + "/metadata"
USERS = {"alice@lab.test": "alice-pass"}
KEY = open(os.environ.get("IDP_KEY", "idp.key"), "rb").read()
CERT = open(os.environ.get("IDP_CERT", "idp.crt"), "rb").read()
SESSIONS = {}  # IdP session cookie -> user
NS = {"samlp": "urn:oasis:names:tc:SAML:2.0:protocol", "saml": "urn:oasis:names:tc:SAML:2.0:assertion"}


def now(delta=0):
    return (datetime.datetime.now(datetime.timezone.utc) + datetime.timedelta(seconds=delta)).strftime("%Y-%m-%dT%H:%M:%SZ")


def parse_request(b64):
    xml = zlib.decompress(base64.b64decode(b64), -15)
    root = etree.fromstring(xml)
    issuer = root.find("saml:Issuer", NS)
    return root.get("ID"), root.get("AssertionConsumerServiceURL"), issuer.text if issuer is not None else ""


def response_for(user, req_id, acs, audience):
    rid, aid = "_r" + secrets.token_hex(16), "_a" + secrets.token_hex(16)
    xml = f"""<samlp:Response xmlns:samlp="{NS['samlp']}" xmlns:saml="{NS['saml']}" ID="{rid}" Version="2.0"
 IssueInstant="{now()}" Destination="{html.escape(acs)}" InResponseTo="{req_id}"><saml:Issuer>{ENTITY}</saml:Issuer>
<samlp:Status><samlp:StatusCode Value="urn:oasis:names:tc:SAML:2.0:status:Success"/></samlp:Status>
<saml:Assertion ID="{aid}" Version="2.0" IssueInstant="{now()}"><saml:Issuer>{ENTITY}</saml:Issuer>
<ds:Signature xmlns:ds="http://www.w3.org/2000/09/xmldsig#" Id="placeholder"/>
<saml:Subject><saml:NameID Format="urn:oasis:names:tc:SAML:1.1:nameid-format:emailAddress">{user}</saml:NameID>
<saml:SubjectConfirmation Method="urn:oasis:names:tc:SAML:2.0:cm:bearer"><saml:SubjectConfirmationData NotOnOrAfter="{now(300)}"
 Recipient="{html.escape(acs)}" InResponseTo="{req_id}"/></saml:SubjectConfirmation></saml:Subject>
<saml:Conditions NotBefore="{now(-60)}" NotOnOrAfter="{now(300)}"><saml:AudienceRestriction><saml:Audience>{html.escape(audience)}</saml:Audience>
</saml:AudienceRestriction></saml:Conditions>
<saml:AuthnStatement AuthnInstant="{now()}" SessionIndex="_s{secrets.token_hex(8)}"><saml:AuthnContext>
<saml:AuthnContextClassRef>urn:oasis:names:tc:SAML:2.0:ac:classes:Password</saml:AuthnContextClassRef></saml:AuthnContext></saml:AuthnStatement>
<saml:AttributeStatement><saml:Attribute Name="email"><saml:AttributeValue>{user}</saml:AttributeValue></saml:Attribute></saml:AttributeStatement>
</saml:Assertion></samlp:Response>"""
    root = etree.fromstring(xml.encode())
    assertion = root.find("saml:Assertion", NS)
    signed = XMLSigner(signature_algorithm="rsa-sha256", digest_algorithm="sha256",
                       c14n_algorithm="http://www.w3.org/2001/10/xml-exc-c14n#").sign(assertion, key=KEY, cert=CERT, reference_uri=aid)
    root.replace(assertion, signed)
    return base64.b64encode(etree.tostring(root)).decode()


class H(BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass

    def page(self, body, cookie=None):
        b = body.encode()
        self.send_response(200)
        self.send_header("Content-Type", "text/html")
        self.send_header("Content-Length", str(len(b)))
        if cookie:
            self.send_header("Set-Cookie", f"idp_session={cookie}; Path=/; HttpOnly")
        self.end_headers()
        self.wfile.write(b)

    def post_back(self, user, saml_request, relay, cookie=None):
        req_id, acs, audience = parse_request(saml_request)
        resp = response_for(user, req_id, acs, audience)
        self.page(f"""<html><body onload="document.forms[0].submit()"><form method="post" action="{html.escape(acs)}">
<input type="hidden" name="SAMLResponse" value="{resp}"><input type="hidden" name="RelayState" value="{html.escape(relay)}">
<noscript><button type="submit">Continue</button></noscript></form></body></html>""", cookie)

    def do_GET(self):
        u = urllib.parse.urlparse(self.path)
        q = urllib.parse.parse_qs(u.query)
        if u.path == "/sso" and "SAMLRequest" in q:
            sr, relay = q["SAMLRequest"][0], q.get("RelayState", [""])[0]
            cookies = dict(c.strip().split("=", 1) for c in (self.headers.get("Cookie") or "").split(";") if "=" in c)
            user = SESSIONS.get(cookies.get("idp_session", ""))
            if user:
                return self.post_back(user, sr, relay)
            return self.page(f"""<html><body><h1>Lab IdP</h1><form method="post" action="/login">
<input type="hidden" name="SAMLRequest" value="{html.escape(sr)}"><input type="hidden" name="RelayState" value="{html.escape(relay)}">
<label>Email <input name="username" type="email"></label> <label>Password <input name="password" type="password"></label>
<button type="submit">Sign in</button></form></body></html>""")
        self.page("<h1>Lab IdP</h1>")

    def do_POST(self):
        form = urllib.parse.parse_qs(self.rfile.read(int(self.headers.get("Content-Length") or 0)).decode())
        user, pw = form.get("username", [""])[0], form.get("password", [""])[0]
        if self.path != "/login" or USERS.get(user) != pw:
            return self.page("<p>Sign-in failed.</p>")
        sid = secrets.token_hex(16)
        SESSIONS[sid] = user
        self.post_back(user, form["SAMLRequest"][0], form.get("RelayState", [""])[0], sid)


if __name__ == "__main__":
    ThreadingHTTPServer(("0.0.0.0", int(os.environ.get("PORT", "80"))), H).serve_forever()
