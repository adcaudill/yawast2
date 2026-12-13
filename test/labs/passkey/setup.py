#!/usr/bin/env python3
"""Sets up the passkey lab: a user, alice / Alice-pass-12345, with a
repository. Idempotent."""
import base64
import json
import subprocess
import time
import urllib.error
import urllib.request

BASE = "http://localhost:8996"
HERE = __file__.rsplit("/", 1)[0]

for _ in range(100):
    try:
        urllib.request.urlopen(BASE + "/api/healthz", timeout=5)
        break
    except (urllib.error.URLError, ConnectionError):
        time.sleep(3)
auth = "Basic " + base64.b64encode(b"alice:Alice-pass-12345").decode()
try:
    urllib.request.urlopen(urllib.request.Request(BASE + "/api/v1/user", headers={"Authorization": auth}), timeout=10)
    print("already set up")
    raise SystemExit
except urllib.error.HTTPError:
    pass
subprocess.run(["docker", "compose", "-f", HERE + "/compose.yaml", "exec", "-T", "-u", "git", "gitea", "gitea", "admin", "user", "create",
                "--username", "alice", "--password", "Alice-pass-12345", "--email", "alice@example.com", "--must-change-password=false"],
               check=True)
req = urllib.request.Request(BASE + "/api/v1/user/repos", method="POST",
                             data=json.dumps({"name": "notes", "auto_init": True, "description": "Lab repository"}).encode(),
                             headers={"Content-Type": "application/json", "Authorization": auth})
urllib.request.urlopen(req, timeout=30)
print("set up: alice / Alice-pass-12345 at " + BASE + "/user/login")
