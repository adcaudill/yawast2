#!/usr/bin/env python3
"""Sets up the inbox lab's Ghost: its owner, owner@lab.test /
Owner-pass-12345 (GreenMail holds owner@lab.test's mail, read with the
same address and Owner-mail-12345). Idempotent."""
import json
import time
import urllib.error
import urllib.request

BASE = "http://127.0.0.1:2370/ghost/api/admin"
HEADERS = {"Content-Type": "application/json", "Origin": "http://127.0.0.1:2370", "Accept-Version": "v6.0"}

for _ in range(100):
    try:
        with urllib.request.urlopen(urllib.request.Request(BASE + "/authentication/setup/", headers=HEADERS), timeout=5) as r:
            done = json.load(r)["setup"][0]["status"]
        break
    except (urllib.error.URLError, ConnectionError, KeyError):
        time.sleep(3)
if done:
    print("already set up")
    raise SystemExit
body = {"setup": [{"name": "Lab Owner", "email": "owner@lab.test", "password": "Owner-pass-12345", "blogTitle": "Inbox Lab"}]}
req = urllib.request.Request(BASE + "/authentication/setup/", data=json.dumps(body).encode(), headers=HEADERS, method="POST")
with urllib.request.urlopen(req, timeout=30) as r:
    r.read()
print("set up: owner@lab.test / Owner-pass-12345 at http://127.0.0.1:2370/ghost/")
