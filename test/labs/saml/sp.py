#!/usr/bin/env python3
"""A SAML service provider with one flaw, by MODE, for auth.saml; see
README.md. Each verifies what it should but for its flaw:

  nosig    never verifies the signature
  keyinfo  verifies it with the certificate the response carries (KeyInfo),
           so any key passes
  xsw      verifies the signature, then reads the first assertion in the
           document, not the signed one (signature wrapping)
  comment  reads the NameID with lxml's .text, which stops at a comment
           (CVE-2017-11427's family)
  replay   takes an assertion it has seen before (no record of their IDs)

GET / says who's signed in; /login starts single sign-on at the IdP.
"""
import base64, datetime, json, os, secrets, urllib.parse, zlib
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from lxml import etree
from signxml import XMLVerifier

MODE = os.environ.get("MODE", "nosig")
PUBLIC = os.environ.get("SP_URL", "http://127.0.0.1:9732")
IDP = os.environ.get("IDP_URL", "http://127.0.0.1:9731")
ENTITY, ACS = PUBLIC + "/metadata", PUBLIC + "/acs"
IDP_CERT = open(os.environ.get("IDP_CERT", "idp.crt")).read()
NS = {"samlp": "urn:oasis:names:tc:SAML:2.0:protocol", "saml": "urn:oasis:names:tc:SAML:2.0:assertion",
      "ds": "http://www.w3.org/2000/09/xmldsig#"}
SESSIONS, USED = {}, set()
STATS = {"acs_posts": 0, "signins": 0}  # GET /stats: validate.py checks the forgeries arrived


class Rejected(Exception):
    pass


def parse_time(s):
    return datetime.datetime.strptime(s, "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=datetime.timezone.utc)


def nameid_text(node):
    if MODE == "comment":
        return node.text or ""  # stops at the first comment: the flaw
    return "".join(node.itertext())


def accept(b64):
    xml = base64.b64decode(b64)
    doc = etree.fromstring(xml, parser=etree.XMLParser(resolve_entities=False, no_network=True))
    if MODE == "nosig":
        assertion = doc.find(".//saml:Assertion", NS)
    else:
        cert = IDP_CERT
        if MODE == "keyinfo":
            c = doc.find(".//ds:X509Certificate", NS)
            if c is None:
                raise Rejected("no certificate")
            cert = c.text
        try:
            signed = XMLVerifier().verify(xml, x509_cert=cert, id_attribute="ID").signed_xml
        except Exception as e:
            raise Rejected(f"signature: {e}") from e
        if signed is None or etree.QName(signed).localname != "Assertion":
            raise Rejected("the signed element isn't an assertion")
        if MODE == "xsw":
            assertion = doc.find(".//saml:Assertion", NS)  # the first: the flaw
        else:
            # The signed assertion, in the document as it came (by its ID).
            matches = doc.xpath("//saml:Assertion[@ID=$id]", namespaces=NS, id=signed.get("ID"))
            if len(matches) != 1:
                raise Rejected("ambiguous assertion")
            assertion = matches[0]
    if assertion is None:
        raise Rejected("no assertion")
    aid = assertion.get("ID")
    if MODE != "replay":
        if aid in USED:
            raise Rejected("assertion already used")
        USED.add(aid)
    cond = assertion.find("saml:Conditions", NS)
    t = datetime.datetime.now(datetime.timezone.utc)
    if cond is not None and (t > parse_time(cond.get("NotOnOrAfter")) or t < parse_time(cond.get("NotBefore")) - datetime.timedelta(minutes=2)):
        raise Rejected("expired")
    aud = assertion.find(".//saml:Audience", NS)
    if aud is None or aud.text != ENTITY:
        raise Rejected("audience")
    nid = assertion.find("saml:Subject/saml:NameID", NS)
    if nid is None:
        raise Rejected("no NameID")
    return nameid_text(nid)


class H(BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass

    def send(self, status, body, headers=None):
        b = body.encode()
        self.send_response(status)
        self.send_header("Content-Type", "text/html")
        self.send_header("Content-Length", str(len(b)))
        for k, v in (headers or {}).items():
            self.send_header(k, v)
        self.end_headers()
        self.wfile.write(b)

    def user(self):
        cookies = dict(c.strip().split("=", 1) for c in (self.headers.get("Cookie") or "").split(";") if "=" in c)
        return SESSIONS.get(cookies.get("sp_session", ""))

    def do_GET(self):
        u = urllib.parse.urlparse(self.path)
        if u.path == "/":
            who = self.user()
            if who:
                return self.send(200, f"<h1>Notes</h1><p>Signed in as <b id=who>{who}</b>. <a href='/logout'>Sign out</a></p>")
            return self.send(200, "<h1>Notes</h1><p>Not signed in. <a href='/login'>Sign in</a></p>")
        if u.path == "/login":
            rid = "_q" + secrets.token_hex(16)
            req = (f'<samlp:AuthnRequest xmlns:samlp="{NS["samlp"]}" xmlns:saml="{NS["saml"]}" ID="{rid}" Version="2.0" '
                   f'IssueInstant="{datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")}" '
                   f'AssertionConsumerServiceURL="{ACS}"><saml:Issuer>{ENTITY}</saml:Issuer></samlp:AuthnRequest>')
            c = zlib.compressobj(9, zlib.DEFLATED, -15)
            sr = base64.b64encode(c.compress(req.encode()) + c.flush()).decode()
            return self.send(302, "", {"Location": IDP + "/sso?" + urllib.parse.urlencode({"SAMLRequest": sr, "RelayState": "/"})})
        if u.path == "/stats":
            return self.send(200, json.dumps(STATS), {"Content-Type": "application/json"})
        if u.path == "/logout":
            return self.send(302, "", {"Location": "/", "Set-Cookie": "sp_session=; Max-Age=0; Path=/"})
        self.send(404, "not found")

    def do_POST(self):
        if self.path != "/acs":
            return self.send(404, "not found")
        STATS["acs_posts"] += 1
        form = urllib.parse.parse_qs(self.rfile.read(int(self.headers.get("Content-Length") or 0)).decode())
        try:
            who = accept(form["SAMLResponse"][0])
        except (Rejected, KeyError, etree.XMLSyntaxError, ValueError) as e:
            return self.send(403, f"<p>Sign-in refused: {e}</p>")
        STATS["signins"] += 1
        sid = secrets.token_hex(16)
        SESSIONS[sid] = who
        self.send(302, "", {"Location": form.get("RelayState", ["/"])[0] or "/", "Set-Cookie": f"sp_session={sid}; Path=/; HttpOnly"})


if __name__ == "__main__":
    ThreadingHTTPServer(("0.0.0.0", int(os.environ.get("PORT", "80"))), H).serve_forever()
