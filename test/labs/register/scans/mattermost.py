#!/usr/bin/env python3
"""Mattermost (port 9023) for a full scan: `seed` posts a few messages in
the lab team's town square as siteadmin; `snapshot` prints counts and
lists through mmctl's local mode (users, teams, channels, a hash of the
configuration), to compare before and after a scan."""
import hashlib, json, subprocess, sys, urllib.request

BASE = "http://127.0.0.1:9023"
LAB = __file__.rsplit("/", 2)[0]


def mmctl(*args):
    out = subprocess.run(["docker", "compose", "exec", "-T", "mattermost", "mmctl", "--local", "--json", *args],
                         capture_output=True, text=True, cwd=LAB)
    return json.loads(out.stdout or "[]")


def api(method, path, token=None, body=None):
    req = urllib.request.Request(BASE + path, method=method, data=json.dumps(body).encode() if body is not None else None,
                                 headers={"Content-Type": "application/json", **({"Authorization": "Bearer " + token} if token else {})})
    with urllib.request.urlopen(req) as r:
        return r.headers.get("Token"), json.loads(r.read() or b"null")


def seed():
    token, _ = api("POST", "/api/v4/users/login", body={"login_id": "siteadmin", "password": "Siteadmin-pass-12345"})
    _, team = api("GET", "/api/v4/teams/name/lab", token)
    _, ch = api("GET", f"/api/v4/teams/{team['id']}/channels/name/town-square", token)
    for msg in ("Welcome to the lab team.", "Release notes are in the wiki.", "Standup at 10."):
        api("POST", "/api/v4/posts", token, {"channel_id": ch["id"], "message": msg})
    print("seeded 3 posts in", ch["id"])


def snapshot():
    users = mmctl("user", "list", "--all")
    print("users", len(users))
    print("users active", sum(1 for u in users if not u.get("delete_at")))
    print("admins", sum(1 for u in users if "system_admin" in u.get("roles", "")))
    teams = mmctl("team", "list")
    print("teams", len(teams))
    for t in teams:
        print("channels", t["name"], len(mmctl("channel", "list", t["name"])))
    cfg = mmctl("config", "show")
    print("config", hashlib.md5(json.dumps(cfg, sort_keys=True).encode()).hexdigest())
    for u in sorted(users, key=lambda u: u["username"]):
        print(u["username"], u.get("email"), u.get("roles"), "deleted" if u.get("delete_at") else "")


{"seed": seed, "snapshot": snapshot}[sys.argv[1]]()
