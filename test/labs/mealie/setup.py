#!/usr/bin/env python3
"""Sets up the Mealie lab: the admin's password (scan@example.com /
Scan-pass-12345, from Mealie's default changeme@example.com), a user
(alice@example.com / Alice-pass-12345), recipes, and tags. Idempotent."""
import json
import time
import urllib.error
import urllib.parse
import urllib.request

BASE = "http://127.0.0.1:9001/api"


def call(method, path, body=None, token=None, form=False):
    headers = {}
    data = None
    if body is not None:
        if form:
            data, headers["Content-Type"] = urllib.parse.urlencode(body).encode(), "application/x-www-form-urlencoded"
        else:
            data, headers["Content-Type"] = json.dumps(body).encode(), "application/json"
    if token:
        headers["Authorization"] = "Bearer " + token
    req = urllib.request.Request(BASE + path, method=method, data=data, headers=headers)
    with urllib.request.urlopen(req, timeout=60) as r:
        out = r.read()
    return json.loads(out) if out else None


def login(user, pw):
    return call("POST", "/auth/token", {"username": user, "password": pw}, form=True)["access_token"]


for _ in range(100):
    try:
        urllib.request.urlopen("http://127.0.0.1:9001/api/app/about", timeout=5)
        break
    except (urllib.error.URLError, ConnectionError):
        time.sleep(3)
try:
    login("scan@example.com", "Scan-pass-12345")
    print("already set up")
    raise SystemExit
except urllib.error.HTTPError:
    pass
t = login("changeme@example.com", "MyPassword")
me = call("GET", "/users/self", token=t)
call("PUT", f"/users/{me['id']}", {**me, "email": "scan@example.com", "username": "scanadmin", "fullName": "Scan Admin"}, token=t)
t = login("scan@example.com", "MyPassword")
call("PUT", "/users/password", {"currentPassword": "MyPassword", "newPassword": "Scan-pass-12345"}, token=t)
t = login("scan@example.com", "Scan-pass-12345")
call("POST", "/admin/users", {"username": "alice", "fullName": "Alice Lab", "email": "alice@example.com",
                               "password": "Alice-pass-12345", "admin": False, "group": me["group"]}, token=t)
for name in ["Lab Pancakes", "Tomato Soup", "Bread"]:
    slug = call("POST", "/recipes", {"name": name}, token=t)
    r = call("GET", f"/recipes/{slug}", token=t)
    r["description"] = f"A lab recipe: {name}."
    r["recipeIngredient"] = [{"note": "1 cup flour"}, {"note": "2 eggs"}]
    r["recipeInstructions"] = [{"text": "Mix."}, {"text": "Cook."}]
    call("PUT", f"/recipes/{slug}", r, token=t)
call("POST", "/organizers/tags", {"name": "lab"}, token=t)
print("set up: sign in at http://127.0.0.1:9001/login as scan@example.com")
