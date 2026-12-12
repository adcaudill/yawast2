#!/usr/bin/env python3
"""Sets up the Gitea lab: the admin (scanadmin / Scan-pass-12345), a user
(alice / Alice-pass-12345), repositories with issues (one of the admin's
private), a pull request
branch, and a wiki page. Idempotent."""
import base64
import json
import subprocess
import time
import urllib.error
import urllib.request

BASE = "http://127.0.0.1:8997/api/v1"
HERE = __file__.rsplit("/", 1)[0]


def call(method, path, body=None, user=("scanadmin", "Scan-pass-12345")):
    auth = base64.b64encode(f"{user[0]}:{user[1]}".encode()).decode()
    req = urllib.request.Request(BASE + path, method=method, data=json.dumps(body).encode() if body is not None else None,
                                 headers={"Content-Type": "application/json", "Authorization": "Basic " + auth})
    with urllib.request.urlopen(req, timeout=30) as r:
        data = r.read()
    return json.loads(data) if data else None


for _ in range(100):
    try:
        urllib.request.urlopen("http://127.0.0.1:8997/api/healthz", timeout=5)
        break
    except (urllib.error.URLError, ConnectionError):
        time.sleep(3)
try:
    call("GET", "/user")
    print("already set up")
    raise SystemExit
except urllib.error.HTTPError:
    pass
compose = ["docker", "compose", "-f", HERE + "/compose.yaml", "exec", "-T", "-u", "git", "gitea", "gitea", "admin", "user", "create"]
subprocess.run(compose + ["--admin", "--username", "scanadmin", "--password", "Scan-pass-12345", "--email", "scanadmin@example.com",
                          "--must-change-password=false"], check=True)
subprocess.run(compose + ["--username", "alice", "--password", "Alice-pass-12345", "--email", "alice@example.com",
                          "--must-change-password=false"], check=True)
for name, owner in [("lab-notes", ("scanadmin", "Scan-pass-12345")), ("alice-project", ("alice", "Alice-pass-12345"))]:
    call("POST", "/user/repos", {"name": name, "auto_init": True, "readme": "Default", "description": "Lab repository"}, owner)
    for i, title in enumerate(["First issue", "A bug report"]):
        call("POST", f"/repos/{owner[0]}/{name}/issues", {"title": title, "body": f"Lab issue {i} with **markdown**."}, owner)
call("POST", "/repos/scanadmin/lab-notes/branches", {"new_branch_name": "feature", "old_branch_name": "main"})
call("POST", "/repos/scanadmin/lab-notes/contents/notes.md", {"content": base64.b64encode(b"# Notes\n").decode(),
                                                               "message": "Add notes", "branch": "feature"})
call("POST", "/repos/scanadmin/lab-notes/pulls", {"title": "Add notes", "head": "feature", "base": "main"})
# A private repository only the admin may see (alice is refused), for
# auth.cross-account: its links are shown the admin and not alice.
call("POST", "/user/repos", {"name": "admin-private", "private": True, "auto_init": True, "readme": "Default",
                             "description": "Private lab repository"})
call("POST", "/repos/scanadmin/admin-private/issues", {"title": "Private issue", "body": "Only the admin sees this."})
call("POST", "/repos/scanadmin/lab-notes/wiki/new", {"title": "Home", "content_base64": base64.b64encode(b"Lab wiki.").decode()})
print("set up: sign in at http://127.0.0.1:8997/user/login as scanadmin")
