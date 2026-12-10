#!/usr/bin/env python3
"""Registers the scan's account (scanner@juice-sh.op), once Juice Shop is up."""
import json, sys, time, urllib.error, urllib.request

BASE = "http://127.0.0.1:8681"
USER = {"email": "scanner@juice-sh.op", "password": "Scanner-pass-1", "passwordRepeat": "Scanner-pass-1",
        "securityQuestion": {"id": 1}, "securityAnswer": "yawast"}

for attempt in range(60):
    try:
        urllib.request.urlopen(BASE + "/rest/admin/application-version", timeout=5)
        break
    except Exception:
        time.sleep(3)
else:
    sys.exit("Juice Shop isn't up")
def post(path, body, token=None):
    h = {"Content-Type": "application/json"}
    if token:
        h["Authorization"] = "Bearer " + token
    req = urllib.request.Request(BASE + path, json.dumps(body).encode(), h)
    with urllib.request.urlopen(req, timeout=30) as r:
        return json.load(r)


try:
    user = post("/api/Users", USER)["data"]
    print("registered", USER["email"])
except urllib.error.HTTPError as e:
    sys.exit(f"register: {e.code} {e.read()[:200]}")
# The answer to the security question, as the app's own registration
# stores it (pages such as /dataerasure need it).
token = post("/rest/user/login", {"email": USER["email"], "password": USER["password"]})["authentication"]["token"]
post("/api/SecurityAnswers", {"UserId": user["id"], "answer": USER["securityAnswer"], "SecurityQuestionId": 1}, token)
