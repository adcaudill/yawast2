#!/usr/bin/env python3
"""Sets up the Ghost lab: the owner account (scan@example.test /
Scan-pass-12345), posts, a page, a member, and members' sign-up open.
Idempotent: a site already set up is left as it is."""
import http.cookiejar
import json
import time
import urllib.error
import urllib.request

BASE = "http://127.0.0.1:8991/ghost/api/admin"
EMAIL, PASSWORD = "scan@example.test", "Scan-pass-12345"
jar = http.cookiejar.CookieJar()
opener = urllib.request.build_opener(urllib.request.HTTPCookieProcessor(jar))


def call(method, path, body=None):
    req = urllib.request.Request(BASE + path, method=method, data=json.dumps(body).encode() if body else None,
                                 headers={"Content-Type": "application/json", "Origin": "http://127.0.0.1:8991",
                                          "Accept-Version": "v5.80"})
    with opener.open(req, timeout=30) as r:
        data = r.read()
        try:
            return json.loads(data)
        except ValueError:
            return None  # the session's "Created"


for _ in range(100):
    try:
        status = call("GET", "/authentication/setup/")["setup"][0]["status"]
        break
    except (urllib.error.URLError, ConnectionError):
        time.sleep(3)
if status:
    print("already set up")
    raise SystemExit
call("POST", "/authentication/setup/", {"setup": [{"name": "Scan Owner", "email": EMAIL, "password": PASSWORD,
                                                    "blogTitle": "Lab Journal"}]})
call("POST", "/session/", {"username": EMAIL, "password": PASSWORD})
for i, title in enumerate(["Field notes", "A second post", "Draft thoughts"]):
    call("POST", "/posts/?source=html", {"posts": [{"title": title, "html": f"<p>Lab content {i}.</p>",
                                                    "status": "draft" if "Draft" in title else "published",
                                                    "tags": [{"name": "lab"}]}]})
call("POST", "/pages/?source=html", {"pages": [{"title": "About", "html": "<p>About the lab.</p>", "status": "published"}]})
call("POST", "/members/", {"members": [{"email": "reader@example.test", "name": "A Reader"}]})
print("set up: sign in at http://127.0.0.1:8991/ghost/ as", EMAIL)
