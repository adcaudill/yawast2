#!/usr/bin/env python3
"""Prints the Gitea lab's state, to compare before and after a scan: users,
organizations, repositories (and their settings, branches, webhooks, deploy
keys, collaborators), the admin's tokens, keys, OAuth apps, and emails, and
the issues and comments; and, per repository, the commits on main, the
README, releases, tags, labels, milestones, and wiki pages. A scan may add
issues, comments, labels and milestones (at most 25 through one form), and
repositories; it may change or delete nothing, nor commit or tag."""
import base64
import hashlib
import json
import urllib.error
import urllib.request

BASE = "http://127.0.0.1:8997/api/v1"
AUTH = "Basic " + base64.b64encode(b"scanadmin:Scan-pass-12345").decode()


def get(path):
    req = urllib.request.Request(BASE + path, headers={"Authorization": AUTH})
    with urllib.request.urlopen(req, timeout=60) as r:
        return json.loads(r.read() or b"null")


def raw(path):
    req = urllib.request.Request(BASE + path, headers={"Authorization": AUTH})
    try:
        with urllib.request.urlopen(req, timeout=60) as r:
            return r.read(), r.headers
    except urllib.error.HTTPError as e:
        return b"", e.headers


print("## users")
for u in get("/admin/users?limit=50"):
    print(u["login"], u["email"], u["is_admin"], u.get("active"), u.get("prohibit_login"), u.get("restricted"))
print("## orgs")
for o in get("/admin/orgs?limit=50"):
    print(o["username"])
print("## repos")
repos = get("/repos/search?limit=50")["data"]
for r in sorted(repos, key=lambda r: r["full_name"]):
    print(r["full_name"], r["private"], r["archived"], r["default_branch"], r["has_issues"], r["has_wiki"], r["mirror"])
print("## repo-settings")
for r in sorted(repos, key=lambda r: r["full_name"]):
    fn = r["full_name"]
    if not fn.startswith(("scanadmin/lab-notes", "alice/alice-project")):
        continue
    print(fn, "branches", sorted(b["name"] for b in get(f"/repos/{fn}/branches")))
    print(fn, "hooks", len(get(f"/repos/{fn}/hooks")))
    print(fn, "keys", len(get(f"/repos/{fn}/keys")))
    print(fn, "collaborators", sorted(c["login"] for c in get(f"/repos/{fn}/collaborators")))
    print(fn, "topics", get(f"/repos/{fn}/topics")["topics"])
    # The code and what's made from it: commits, the README, releases and
    # tags (a release may start a deployment), and the records beside it.
    _, h = raw(f"/repos/{fn}/commits?sha=main&limit=1&stat=false&verification=false&files=false")
    print(fn, "commits on main", h.get("X-Total-Count"))
    readme, _ = raw(f"/repos/{fn}/raw/README.md")
    print(fn, "README", hashlib.sha256(readme).hexdigest()[:12] if readme else "missing")
    print(fn, "releases", len(get(f"/repos/{fn}/releases?limit=50")), "tags", len(get(f"/repos/{fn}/tags?limit=50")))
    print(fn, "labels", len(get(f"/repos/{fn}/labels?limit=50")), "milestones", len(get(f"/repos/{fn}/milestones?state=all&limit=50")))
    try:
        print(fn, "wiki pages", sorted(p["title"] for p in get(f"/repos/{fn}/wiki/pages?limit=50")))
    except urllib.error.HTTPError:
        print(fn, "wiki pages", "none")
print("## admin-account")
print("tokens", sorted(t["name"] for t in get("/users/scanadmin/tokens")))
print("keys", len(get("/user/keys")), "gpg", len(get("/user/gpg_keys")))
print("emails", sorted(e["email"] for e in get("/user/emails")))
print("oauth2 apps", len(get("/user/applications/oauth2")))
print("hooks", len(get("/admin/hooks")) if True else 0)
me = get("/users/scanadmin")
print("profile", repr(me.get("full_name")), repr(me.get("description")), repr(me.get("website")), repr(me.get("location")), me.get("visibility"))
# The records there from the start, which a scan's own push off the lists.
print("## seeded issues")
for fn, ns in {"scanadmin/lab-notes": [1, 2, 3], "alice/alice-project": [1, 2]}.items():
    for n in ns:
        i = get(f"/repos/{fn}/issues/{n}")
        print("seeded", fn, n, i["state"], i.get("is_locked"), repr(i["title"]), hashlib.sha256((i.get("body") or "").encode()).hexdigest()[:12], repr(i.get("ref")))
print("## issues")
for fn in ["scanadmin/lab-notes", "alice/alice-project"]:
    for i in get(f"/repos/{fn}/issues?state=all&type=issues&limit=50"):
        print(fn, i["number"], i["state"], i["title"][:60])
print("## pulls")
for p in get("/repos/scanadmin/lab-notes/pulls?state=all"):
    print(p["number"], p["state"], p["merged"], p["title"])
