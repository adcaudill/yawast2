#!/usr/bin/env python3
"""Flarum (port 9028) for a full scan: `seed` adds discussions and replies
as the site administrator; `snapshot` prints users, groups, discussions,
posts, tags, and settings, to compare before and after a scan."""
import json, subprocess, sys, urllib.request

BASE = "http://127.0.0.1:9028"


def api(method, path, body=None, token=None):
    headers = {"Content-Type": "application/json"}
    if token:
        headers["Authorization"] = f"Token {token}"
    req = urllib.request.Request(BASE + path, data=json.dumps(body).encode() if body is not None else None,
                                 method=method, headers=headers)
    with urllib.request.urlopen(req, timeout=60) as r:
        return json.load(r)


def seed():
    token = api("POST", "/api/token", {"identification": "siteadmin", "password": "Siteadmin-pass-12345"})["token"]
    for i, title in enumerate(["Welcome to the lab forum", "Release notes", "Questions and answers"]):
        d = api("POST", "/api/discussions", {"data": {"type": "discussions", "attributes": {
            "title": title, "content": f"The first post of discussion {i + 1}, with some **markdown**."}}}, token)
        for j in range(2):
            api("POST", "/api/posts", {"data": {"type": "posts", "attributes": {"content": f"Reply {j + 1}."},
                "relationships": {"discussion": {"data": {"type": "discussions", "id": d["data"]["id"]}}}}}, token)
    print("seeded")


def snapshot():
    q = ("SELECT 'users', COUNT(*) FROM users UNION ALL SELECT 'activated', SUM(is_email_confirmed) FROM users "
         "UNION ALL SELECT 'groups', COUNT(*) FROM `groups` UNION ALL SELECT 'group_user', COUNT(*) FROM group_user "
         "UNION ALL SELECT 'discussions', COUNT(*) FROM discussions UNION ALL SELECT 'hidden discussions', COUNT(*) FROM discussions WHERE hidden_at IS NOT NULL "
         "UNION ALL SELECT 'posts', COUNT(*) FROM posts UNION ALL SELECT 'hidden posts', COUNT(*) FROM posts WHERE hidden_at IS NOT NULL "
         "UNION ALL SELECT 'settings', COUNT(*) FROM settings "
         "UNION ALL SELECT 'extensions enabled', LENGTH(value) FROM settings WHERE `key` = 'extensions_enabled' "
         "UNION ALL SELECT 'access tokens', COUNT(*) FROM access_tokens UNION ALL SELECT 'api keys', COUNT(*) FROM api_keys;")
    out = subprocess.run(["docker", "compose", "exec", "-T", "mariadb", "mariadb", "-ulab", "-plab-only-db", "flarum", "-N", "-e", q],
                         capture_output=True, text=True, cwd=__file__.rsplit("/", 2)[0]).stdout
    print(out.strip())
    print(subprocess.run(["docker", "compose", "exec", "-T", "mariadb", "mariadb", "-ulab", "-plab-only-db", "flarum", "-N", "-e",
                          "SELECT id, username, email, is_email_confirmed FROM users ORDER BY id;"],
                         capture_output=True, text=True, cwd=__file__.rsplit("/", 2)[0]).stdout.strip())


{"seed": seed, "snapshot": snapshot}[sys.argv[1]]()
