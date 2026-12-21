#!/usr/bin/env python3
"""Wiki.js (port 9024) for a full scan: `seed` creates pages as the site
administrator; `snapshot` prints users, groups, pages, comments, API keys
and settings, to compare before and after a scan."""
import json, subprocess, sys, urllib.request

BASE = "http://127.0.0.1:9024"
HERE = __file__.rsplit("/", 2)[0]


def gql(query, token=None):
    headers = {"Content-Type": "application/json"}
    if token:
        headers["Authorization"] = f"Bearer {token}"
    req = urllib.request.Request(BASE + "/graphql", data=json.dumps({"query": query}).encode(), headers=headers)
    with urllib.request.urlopen(req, timeout=60) as r:
        return json.load(r)


def seed():
    jwt = gql('mutation { authentication { login(username: "siteadmin@lab.test", password: "Siteadmin-pass-12345", '
              'strategy: "local") { jwt } } }')["data"]["authentication"]["login"]["jwt"]
    for path, title in [("home", "Home"), ("guides/getting-started", "Getting started"), ("guides/faq", "FAQ")]:
        r = gql('mutation { pages { create(content: "# %s\\n\\nSome content, and a [link](/guides/faq).", '
                'description: "%s", editor: "markdown", isPublished: true, isPrivate: false, locale: "en", '
                'path: "%s", tags: ["lab"], title: "%s") { responseResult { succeeded message } } } }'
                % (title, title, path, title), jwt)
        print(path, r["data"]["pages"]["create"]["responseResult"])


def sql(q):
    return subprocess.run(["docker", "compose", "exec", "-T", "wikidb", "psql", "-U", "wiki", "-d", "wiki", "-At", "-F", "\t", "-c", q],
                          capture_output=True, text=True, cwd=HERE)


def snapshot():
    for name, q in [("users", "SELECT COUNT(*) FROM users"), ("verified", "SELECT COUNT(*) FROM users WHERE \"isVerified\""),
                    ("groups", "SELECT COUNT(*) FROM groups"), ("userGroups", "SELECT COUNT(*) FROM \"userGroups\""),
                    ("pages", "SELECT COUNT(*) FROM pages"), ("pageHistory", "SELECT COUNT(*) FROM \"pageHistory\""),
                    ("comments", "SELECT COUNT(*) FROM comments"), ("apiKeys", "SELECT COUNT(*) FROM \"apiKeys\""),
                    ("assets", "SELECT COUNT(*) FROM assets"), ("settings", "SELECT md5(string_agg(key || value::text, ',' ORDER BY key)) FROM settings"),
                    ("authentication", "SELECT md5(string_agg(key || config::text || \"selfRegistration\"::text, ',' ORDER BY key)) FROM authentication")]:
        r = sql(q)
        print(name, r.stdout.strip() or r.stderr.strip()[:120])
    print(sql("SELECT id, email, \"isVerified\", \"isActive\" FROM users ORDER BY id").stdout.strip())


{"seed": seed, "snapshot": snapshot}[sys.argv[1]]()
