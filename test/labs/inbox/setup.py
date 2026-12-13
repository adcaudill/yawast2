#!/usr/bin/env python3
"""Sets up the inbox lab's Ghost: its owner, owner@lab.test /
Owner-pass-12345 (GreenMail holds owner@lab.test's mail, read with the
same address and Owner-mail-12345); a member, member@lab.test, who signs
in by magic link (mail read with Member-mail-12345); and /signin/, a page
(Ghost keeps the theme's members form on it: for an existing member, it
emails a sign-in link). Idempotent."""
import http.cookiejar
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
# The first sign-in after setting up is trusted (no emailed code): the
# member and the sign-in page are made in that session.
jar = http.cookiejar.CookieJar()
opener = urllib.request.build_opener(urllib.request.HTTPCookieProcessor(jar))


def post(path, body):
    req = urllib.request.Request(BASE + path, data=json.dumps(body).encode(), headers=HEADERS, method="POST")
    with opener.open(req, timeout=30) as r:
        return r.read()


post("/authentication/setup/", {"setup": [{"name": "Lab Owner", "email": "owner@lab.test", "password": "Owner-pass-12345",
                                            "blogTitle": "Inbox Lab"}]})
post("/session", {"username": "owner@lab.test", "password": "Owner-pass-12345"})
post("/members/", {"members": [{"email": "member@lab.test", "name": "Lab Member"}]})
form = ('<form data-members-form="signin"><label>Email address <input data-members-email type="email" required></label> '
        '<button type="submit">Send me a sign-in link</button></form>'
        '<p data-members-success>Check your inbox for the link.</p>')
post("/pages/?source=html", {"pages": [{"title": "Sign in", "slug": "signin", "status": "published", "html": form}]})
print("set up: owner@lab.test / Owner-pass-12345 at http://127.0.0.1:2370/ghost/; member@lab.test signs in at /signin/")
