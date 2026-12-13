#!/usr/bin/env python3
"""Turns on two-factor sign-in (TOTP) for the administrator through
Directus's API, and prints the authenticator secret, for scanning with an
account whose form sign-in has totp. Run after setup.py, on a fresh lab.
(The Editor role may not change its own two-factor settings.)"""
import base64
import hashlib
import hmac
import json
import struct
import sys
import time
import urllib.error
import urllib.request

BASE = "http://127.0.0.1:8995"
EMAIL, PASSWORD = "scan@example.com", "Scan-pass-12345"


def call(path, body, token=None):
    headers = {"Content-Type": "application/json"}
    if token:
        headers["Authorization"] = "Bearer " + token
    req = urllib.request.Request(BASE + path, data=json.dumps(body).encode(), headers=headers)
    with urllib.request.urlopen(req, timeout=30) as r:
        data = r.read()
    return json.loads(data)["data"] if data else None


def code(secret):
    key = base64.b32decode(secret + "=" * (-len(secret) % 8))
    mac = hmac.new(key, struct.pack(">Q", int(time.time() // 30)), hashlib.sha1).digest()
    off = mac[-1] & 0x0F
    return "%06d" % ((struct.unpack(">I", mac[off:off + 4])[0] & 0x7FFFFFFF) % 1000000)


token = call("/auth/login", {"email": EMAIL, "password": PASSWORD})["access_token"]
secret = call("/users/me/tfa/generate", {"password": PASSWORD}, token)["secret"]
call("/users/me/tfa/enable", {"secret": secret, "otp": code(secret)}, token)
try:
    call("/auth/login", {"email": EMAIL, "password": PASSWORD})
    sys.exit("two-factor sign-in is not on")
except urllib.error.HTTPError:
    pass  # signing in without a code is refused now
print(secret)
