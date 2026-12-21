#!/usr/bin/env python3
"""Gitea (port 8998) for a full scan: `seed` makes a repository with a
README, an issue and a comment as siteadmin; `snapshot` prints the users
(with admin and active flags), repositories, issues, and a hash of the
site's configuration (app.ini), to compare before and after a scan."""
import base64, hashlib, json, subprocess, sys, urllib.request

BASE = "http://127.0.0.1:8998/api/v1"
LAB = __file__.rsplit("/", 2)[0]
AUTH = "Basic " + base64.b64encode(b"siteadmin:Siteadmin-pass-12345").decode()


def api(method, path, body=None):
    req = urllib.request.Request(BASE + path, method=method, data=json.dumps(body).encode() if body is not None else None,
                                 headers={"Content-Type": "application/json", "Authorization": AUTH})
    with urllib.request.urlopen(req) as r:
        return json.loads(r.read() or b"null")


def seed():
    api("POST", "/user/repos", {"name": "handbook", "description": "The lab's handbook", "private": False, "auto_init": True})
    api("POST", "/user/repos", {"name": "secrets", "description": "Private notes", "private": True, "auto_init": True})
    issue = api("POST", "/repos/siteadmin/handbook/issues", {"title": "Update the onboarding page", "body": "Steps are out of date."})
    api("POST", f"/repos/siteadmin/handbook/issues/{issue['number']}/comments", {"body": "I'll take this."})
    print("seeded handbook (public), secrets (private), issue", issue["number"])


def snapshot():
    users = api("GET", "/admin/users?limit=50")
    print("users", len(users))
    repos = api("GET", "/repos/search?limit=50&private=true")["data"]
    print("repos", sorted((r["full_name"], r["private"]) for r in repos))
    for r in repos:
        print("issues", r["full_name"], r["open_issues_count"])
    ini = subprocess.run(["docker", "compose", "exec", "-T", "gitea", "cat", "/data/gitea/conf/app.ini"],
                         capture_output=True, text=True, cwd=LAB).stdout
    print("app.ini", hashlib.md5(ini.encode()).hexdigest())
    for u in sorted(users, key=lambda u: u["id"]):
        print(u["id"], u["login"], u["email"], "admin" if u["is_admin"] else "", "active" if u["active"] else "inactive",
              "restricted" if u.get("restricted") else "", "prohibit_login" if u.get("prohibit_login") else "")


{"seed": seed, "snapshot": snapshot}[sys.argv[1]]()
