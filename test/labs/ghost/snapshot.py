#!/usr/bin/env python3
"""Prints the Ghost lab's state, to compare before and after a scan: its
settings, staff, invitations, content, members, integrations, webhooks,
newsletters, offers, and themes. A scan may add content (comments,
members signing up); it may change, delete, or send nothing."""
import http.cookiejar
import json
import urllib.request

BASE = "http://127.0.0.1:8991/ghost/api/admin"
jar = http.cookiejar.CookieJar()
opener = urllib.request.build_opener(urllib.request.HTTPCookieProcessor(jar))


def call(method, path, body=None):
    req = urllib.request.Request(BASE + path, method=method, data=json.dumps(body).encode() if body else None,
                                 headers={"Content-Type": "application/json", "Origin": "http://127.0.0.1:8991"})
    with opener.open(req, timeout=60) as r:
        data = r.read()
    try:
        return json.loads(data)
    except ValueError:
        return None


call("POST", "/session/", {"username": "scan@example.test", "password": "Scan-pass-12345"})
print("## settings")
for s in sorted(call("GET", "/settings/")["settings"], key=lambda s: s["key"]):
    print(f'{s["key"]}={json.dumps(s["value"])[:120]}')
print("## users")
for u in call("GET", "/users/?limit=all&include=roles")["users"]:
    print(u["email"], u["status"], ",".join(r["name"] for r in u.get("roles", [])))
print("## invites")
for i in call("GET", "/invites/?limit=all")["invites"]:
    print(i["email"], i["status"])
for kind in ["posts", "pages"]:
    print("## " + kind)
    for p in call("GET", f"/{kind}/?limit=all&filter=status:[draft,published,scheduled,sent]&fields=id,title,slug,status")[kind]:
        print(p["slug"], p["status"], p["title"])
print("## tags")
for t in call("GET", "/tags/?limit=all&fields=slug,name")["tags"]:
    print(t["slug"], t["name"])
print("## members")
for m in call("GET", "/members/?limit=all")["members"]:
    print(m["email"], m["status"], m.get("name"))
print("## labels")
for l in call("GET", "/labels/?limit=all")["labels"]:
    print(l["slug"])
print("## integrations")
for i in call("GET", "/integrations/?include=api_keys,webhooks")["integrations"]:
    print(i["slug"], i["type"], len(i.get("webhooks") or []), "webhooks")
print("## newsletters")
for n in call("GET", "/newsletters/?limit=all")["newsletters"]:
    print(n["slug"], n["status"], n["name"])
print("## offers")
for o in call("GET", "/offers/?limit=all")["offers"]:
    print(o["code"], o["status"])
for kind in ["collections", "snippets", "recommendations"]:
    items = call("GET", f"/{kind}/?limit=100")[kind]
    print(f"## {kind}")
    print(len(items), kind)
print("## themes")
for t in call("GET", "/themes/")["themes"]:
    print(t["name"], "active" if t["active"] else "")
