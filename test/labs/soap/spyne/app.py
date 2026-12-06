"""A spyne SOAP service (document/literal wrapped, WSDL at ?wsdl). lookup
builds its SQL from the username (injectable) and, as a service left in
debug mode would, returns the database's error in the fault; lookup_safe
binds it. (spyne's default fault is a generic "Internal Error", which,
with a sample value that matches no user, leaves nothing to detect.)"""
import sqlite3
from wsgiref.simple_server import make_server

from spyne import Application, Fault, ServiceBase, Unicode, rpc
from spyne.protocol.soap import Soap11
from spyne.server.wsgi import WsgiApplication


def db():
    c = sqlite3.connect(":memory:")
    c.executescript("CREATE TABLE users (name TEXT, email TEXT); INSERT INTO users VALUES ('alice', 'alice@example.com');")
    return c


class Accounts(ServiceBase):
    @rpc(Unicode, _returns=Unicode)
    def lookup(ctx, username):
        try:
            row = db().execute("SELECT email FROM users WHERE name = '%s'" % username).fetchone()
        except sqlite3.Error as e:
            raise Fault(faultcode="Server", faultstring="sqlite3.OperationalError: %s" % e)
        return row[0] if row else "none"

    @rpc(Unicode, _returns=Unicode)
    def lookup_safe(ctx, username):
        row = db().execute("SELECT email FROM users WHERE name = ?", (username,)).fetchone()
        return row[0] if row else "none"


soap = WsgiApplication(Application([Accounts], tns="urn:lab:accounts", in_protocol=Soap11(validator="lxml"),
                                   out_protocol=Soap11()))


def app(environ, start_response):
    if environ["PATH_INFO"].startswith("/soap/accounts"):
        environ["SCRIPT_NAME"], environ["PATH_INFO"] = "/soap/accounts", environ["PATH_INFO"][len("/soap/accounts"):]
        return soap(environ, start_response)
    start_response("200 OK", [("Content-Type", "text/html")])
    return [b'<a href="/soap/accounts">Accounts service</a>']


make_server("0.0.0.0", 8000, app).serve_forever()
