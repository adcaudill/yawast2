"""A small JSON API described by /openapi.json, for the api-access lab.
Every operation but /status needs a bearer token (lab-token-123), and
/reports an API key (X-API-Key: lab-key-456). VULN=1 gets them wrong:

- /api/v2/orders/{id}: the token check is left off; done right, it's on.
- /api/v2/profile: any bearer token is taken; done right, only the real one.
- /api/v2/reports: any API key is taken; done right, only the real one.
- /api/v2/users/{id}: answers with fields its schema doesn't list
  (is_admin, password_reset_token, internal_note); done right, only id,
  name, email.
- /api/v1/orders/{id} and /api/v1/users/{id}: the old version still
  answers, without a token (where /api/v2/users needs one); done right,
  it's gone (404).
"""
import http.server, json, os

VULN = os.environ.get("VULN") == "1"
TOKEN, KEY = "lab-token-123", "lab-key-456"

SPEC = {
    "openapi": "3.0.3",
    "info": {"title": "Shop API", "version": "2.0"},
    "servers": [{"url": "/api/v2"}],
    "security": [{"bearerAuth": []}],
    "components": {
        "securitySchemes": {
            "bearerAuth": {"type": "http", "scheme": "bearer"},
            "apiKeyAuth": {"type": "apiKey", "in": "header", "name": "X-API-Key"},
        },
        "schemas": {
            "User": {"type": "object", "properties": {"id": {"type": "integer"}, "name": {"type": "string"}, "email": {"type": "string"}}},
            "Order": {"type": "object", "properties": {"id": {"type": "integer"}, "total": {"type": "number"}, "items": {"type": "array", "items": {"type": "string"}}}},
        },
    },
    "paths": {
        "/status": {"get": {"operationId": "getStatus", "security": [], "responses": {"200": {"description": "ok"}}}},
        "/me": {"get": {"operationId": "getMe", "responses": {"200": {"description": "ok", "content": {"application/json": {"schema": {"$ref": "#/components/schemas/User"}}}}}}},
        "/orders/{id}": {"get": {"operationId": "getOrder", "parameters": [{"name": "id", "in": "path", "required": True, "schema": {"type": "integer"}, "example": 1}],
                                  "responses": {"200": {"description": "ok", "content": {"application/json": {"schema": {"$ref": "#/components/schemas/Order"}}}}}}},
        "/profile": {"get": {"operationId": "getProfile", "responses": {"200": {"description": "ok", "content": {"application/json": {"schema": {"$ref": "#/components/schemas/User"}}}}}}},
        "/reports": {"get": {"operationId": "getReports", "security": [{"apiKeyAuth": []}],
                             "responses": {"200": {"description": "ok", "content": {"application/json": {"schema": {"type": "array", "items": {"type": "object", "properties": {"month": {"type": "string"}, "revenue": {"type": "number"}}}}}}}}}},
        "/users/{id}": {"get": {"operationId": "getUser", "parameters": [{"name": "id", "in": "path", "required": True, "schema": {"type": "integer"}, "example": 1}],
                                 "responses": {"200": {"description": "ok", "content": {"application/json": {"schema": {"$ref": "#/components/schemas/User"}}}}}}},
    },
}

USER = {"id": 1, "name": "Lab User", "email": "lab.user@example.com"}
ORDER = {"id": 1, "total": 42.5, "items": ["book", "pen"]}


class App(http.server.BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def json(self, status, doc):
        b = json.dumps(doc).encode()
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(b)))
        self.end_headers()
        self.wfile.write(b)

    def bearer(self, any_token=False):
        h = self.headers.get("Authorization", "")
        if not h.startswith("Bearer "):
            return False
        return any_token or h[7:] == TOKEN

    def do_GET(self):
        p = self.path.split("?")[0]
        denied = {"error": "unauthorized"}
        if p == "/openapi.json":
            return self.json(200, SPEC)
        if p == "/api/v2/status":
            return self.json(200, {"status": "ok", "version": "2.0"})
        if p == "/api/v2/me":
            return self.json(200, USER) if self.bearer() else self.json(401, denied)
        if p.startswith("/api/v2/orders/"):
            if VULN or self.bearer():  # VULN: the check is left off this route
                return self.json(200, ORDER)
            return self.json(401, denied)
        if p == "/api/v2/profile":
            return self.json(200, USER) if self.bearer(any_token=VULN) else self.json(401, denied)
        if p == "/api/v2/reports":
            k = self.headers.get("X-API-Key", "")
            if k and (VULN or k == KEY):
                return self.json(200, [{"month": "2026-11", "revenue": 1234.5}])
            return self.json(401, denied)
        if p.startswith("/api/v2/users/"):
            if not self.bearer():
                return self.json(401, denied)
            doc = dict(USER)
            if VULN:
                doc.update(is_admin=False, password_reset_token="", internal_note="VIP: refund without review")
            return self.json(200, doc)
        if p.startswith("/api/v1/orders/") and VULN:
            return self.json(200, ORDER)  # the old version, no token needed
        if p.startswith("/api/v1/users/") and VULN:
            return self.json(200, USER)  # v2 asks for a token; v1 never did
        return self.json(404, {"error": "not found"})

    def log_message(self, *args):
        pass


http.server.ThreadingHTTPServer(("", 80), App).serve_forever()
