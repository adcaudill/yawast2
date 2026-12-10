#!/usr/bin/env python3
"""Sets up the Directus lab: an articles collection with items, an Editor
role, and an editor user. The admin (scan@example.com / Scan-pass-12345)
comes from compose.yaml. Idempotent."""
import json
import time
import urllib.error
import urllib.request

BASE = "http://127.0.0.1:8995"
token = None


def call(method, path, body=None):
    headers = {"Content-Type": "application/json"}
    if token:
        headers["Authorization"] = "Bearer " + token
    req = urllib.request.Request(BASE + path, method=method, data=json.dumps(body).encode() if body is not None else None,
                                 headers=headers)
    with urllib.request.urlopen(req, timeout=30) as r:
        data = r.read()
    return json.loads(data) if data else None


for _ in range(100):
    try:
        if call("GET", "/server/health")["status"] == "ok":
            break
    except (urllib.error.URLError, ConnectionError, KeyError):
        pass
    time.sleep(3)
token = call("POST", "/auth/login", {"email": "scan@example.com", "password": "Scan-pass-12345"})["data"]["access_token"]
if any(c["collection"] == "articles" for c in call("GET", "/collections")["data"]):
    print("already set up")
    raise SystemExit
call("POST", "/collections", {"collection": "articles", "meta": {"icon": "article"}, "schema": {}, "fields": [
    {"field": "id", "type": "integer", "meta": {"hidden": True}, "schema": {"is_primary_key": True, "has_auto_increment": True}},
    {"field": "title", "type": "string", "meta": {"interface": "input"}, "schema": {}},
    {"field": "body", "type": "text", "meta": {"interface": "input-rich-text-html"}, "schema": {}},
    {"field": "status", "type": "string", "meta": {"interface": "select-dropdown"}, "schema": {"default_value": "draft"}}]})
for i, title in enumerate(["Field notes", "A second article", "Draft thoughts"]):
    call("POST", "/items/articles", {"title": title, "body": f"<p>Lab content {i}.</p>",
                                     "status": "draft" if "Draft" in title else "published"})
role = call("POST", "/roles", {"name": "Editor", "app_access": True, "admin_access": False})["data"]["id"]
call("POST", "/permissions", {"role": role, "collection": "articles", "action": "read", "fields": ["*"]})
call("POST", "/users", {"email": "editor@example.com", "password": "Editor-pass-12345", "role": role,
                        "first_name": "Ed", "last_name": "Itor"})
print("set up: sign in at", BASE + "/admin/ as scan@example.com")
