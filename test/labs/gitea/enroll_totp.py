#!/usr/bin/env python3
"""Turns on two-factor sign-in (TOTP) for alice, through Gitea's own
settings pages, and prints the authenticator secret, for scanning with an
account whose form sign-in has totp. Run after setup.py, on a fresh lab."""
import base64
import hashlib
import hmac
import http.cookiejar
import re
import struct
import sys
import time
import urllib.parse
import urllib.request

BASE = "http://127.0.0.1:8997"
jar = http.cookiejar.CookieJar()
opener = urllib.request.build_opener(urllib.request.HTTPCookieProcessor(jar))


def get(path):
    with opener.open(BASE + path, timeout=30) as r:
        return r.read().decode()


def post(path, fields):
    data = urllib.parse.urlencode(fields).encode()
    with opener.open(urllib.request.Request(BASE + path, data=data), timeout=30) as r:
        return r.geturl(), r.read().decode()


def csrf(page):
    return re.search(r'name="_csrf" value="([^"]+)"', page).group(1)


def code(secret, at=None):
    key = base64.b32decode(secret + "=" * (-len(secret) % 8))
    mac = hmac.new(key, struct.pack(">Q", int((at or time.time()) // 30)), hashlib.sha1).digest()
    off = mac[-1] & 0x0F
    return "%06d" % ((struct.unpack(">I", mac[off:off + 4])[0] & 0x7FFFFFFF) % 1000000)


page = get("/user/login")
post("/user/login", {"_csrf": csrf(page), "user_name": "alice", "password": "Alice-pass-12345"})
page = get("/user/settings/security/two_factor/enroll")
m = re.search(r"Or enter the secret: ([A-Z2-7]{16,})", page)
if not m:
    sys.exit("no secret on the enrollment page (two-factor already on?)")
secret = m.group(1)
where, page = post("/user/settings/security/two_factor/enroll", {"_csrf": csrf(page), "passcode": code(secret)})
if "two_factor/enroll" in where:
    sys.exit("Gitea refused the code")
print(secret)
