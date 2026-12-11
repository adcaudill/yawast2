#!/usr/bin/env python3
"""Prints the Mealie lab's state, to compare before and after a scan:
users, groups and their preferences, webhooks and notifiers (which send
requests out), API tokens, backups, and content. A scan may add content
(recipes, tags, foods, lists); it may change or delete nothing."""
import json
import urllib.parse
import urllib.request

BASE = "http://127.0.0.1:9001/api"


def call(path, token=None, form=None):
    headers = {"Authorization": "Bearer " + token} if token else {}
    data = urllib.parse.urlencode(form).encode() if form else None
    req = urllib.request.Request(BASE + path, data=data, headers=headers)
    with urllib.request.urlopen(req, timeout=60) as r:
        return json.loads(r.read() or b"null")


t = call("/auth/token", form={"username": "scan@example.com", "password": "Scan-pass-12345"})["access_token"]
items = lambda p: (lambda d: d.get("items", d) if isinstance(d, dict) else d)(call(p, t))
print("## users")
for u in items("/admin/users?perPage=-1"):
    print(u["email"], u["username"], u["admin"], u.get("group"), u.get("canInvite"), u.get("canManage"))
print("## groups")
for g in items("/admin/groups?perPage=-1"):
    print(g["name"], g.get("slug"))
print("## preferences")
print(json.dumps(call("/groups/preferences", t), sort_keys=True)[:400])
print("## outbound")
print("webhooks", len(items("/groups/webhooks?perPage=-1")), "notifiers", len(items("/groups/events/notifications?perPage=-1")))
print("## tokens")
print(sorted(tk["name"] for tk in call("/users/self", t).get("tokens") or []))
print("## backups")
print(len(call("/admin/backups", t).get("imports", [])), "backups")
print("## recipes")
for r in items("/recipes?perPage=-1"):
    print(r["slug"], r["name"][:50])
print("## content")
for kind in ["organizers/tags", "organizers/categories", "foods", "units", "groups/labels", "groups/cookbooks", "groups/shopping/lists"]:
    print(kind, len(items(f"/{kind}?perPage=-1")))
