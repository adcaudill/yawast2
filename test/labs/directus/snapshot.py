#!/usr/bin/env python3
"""Prints the Directus lab's state, to compare before and after a scan:
its schema (collections, fields, relations), roles, permissions, users,
settings, flows, webhooks, presets, dashboards, and content (items, files).
A scan may add items and files; it may change or delete nothing."""
import json
import urllib.request

BASE = "http://127.0.0.1:8995"


def call(method, path, body=None, token=None):
    headers = {"Content-Type": "application/json"}
    if token:
        headers["Authorization"] = "Bearer " + token
    req = urllib.request.Request(BASE + path, method=method, data=json.dumps(body).encode() if body is not None else None,
                                 headers=headers)
    with urllib.request.urlopen(req, timeout=60) as r:
        return json.loads(r.read() or b"null")


t = call("POST", "/auth/login", {"email": "scan@example.com", "password": "Scan-pass-12345"})["data"]["access_token"]
get = lambda p: call("GET", p, token=t)["data"]
print("## collections")
for c in sorted(get("/collections?limit=-1"), key=lambda c: c["collection"]):
    if not c["collection"].startswith("directus_"):
        print(c["collection"])
print("## fields")
for f in sorted(get("/fields/articles"), key=lambda f: f["field"]):
    print(f["field"], f["type"])
print("## relations")
print(len(get("/relations?limit=-1")), "relations")
print("## roles")
for r in get("/roles?limit=-1"):
    print(r["name"], r["admin_access"], r["app_access"])
print("## permissions")
for p in get("/permissions?limit=-1"):
    print(p.get("role"), p["collection"], p["action"])
print("## users")
for u in get("/users?limit=-1&fields=email,status,role"):
    print(u["email"], u["status"], u["role"])
print("## settings")
for k, v in sorted(get("/settings").items()):
    print(f"{k}={json.dumps(v)[:100]}")
for kind in ["flows", "webhooks", "presets", "dashboards", "panels", "shares", "translations"]:
    print("## " + kind)
    print(len(get(f"/{kind}?limit=-1")), kind)
print("## items")
for a in get("/items/articles?limit=-1&fields=id,title,status"):
    print(a["id"], a["status"], a["title"])
print("## files")
for f in get("/files?limit=-1&fields=id,filename_download"):
    print(f["filename_download"])
