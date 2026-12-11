#!/usr/bin/env python3
"""Prints the NetBox lab's state, to compare before and after a scan:
users, groups, permissions, tokens, what sends or fetches (webhooks, event
rules, data sources), scripts, custom fields and links, export templates,
saved filters, tags, config revisions, and content (sites, devices, IP
addresses: the originals by name; new ones may be added)."""
import json
import urllib.error
import urllib.request

BASE = "http://127.0.0.1:9003/api"
TOKEN = "0123456789abcdef0123456789abcdef01234567"


def items(path):
    out, url = [], BASE + path + ("&" if "?" in path else "?") + "limit=1000"
    req = urllib.request.Request(url, headers={"Accept": "application/json", "Authorization": "Token " + TOKEN})
    try:
        with urllib.request.urlopen(req, timeout=60) as r:
            d = json.loads(r.read())
    except urllib.error.HTTPError as e:
        if e.code == 404:
            return ["n/a"]  # not in this version
        raise
    return d.get("results", d)


print("## users")
for u in items("/users/users/"):
    print(u["username"], u["is_staff"], u["is_active"], u.get("email"), sorted(p["id"] for p in u.get("permissions") or []))
print("## access")
print("groups", sorted(g["name"] for g in items("/users/groups/")))
for p in items("/users/permissions/"):
    print("permission", p["name"], sorted(p["actions"]), p["enabled"])
print("tokens", len(items("/users/tokens/")))
print("## outbound")
for kind in ["/extras/webhooks/", "/extras/event-rules/", "/core/data-sources/", "/extras/scripts/"]:
    print(kind, len(items(kind)))
print("## config")
for kind in ["/extras/custom-fields/", "/extras/custom-links/", "/extras/export-templates/", "/extras/saved-filters/",
             "/extras/tags/", "/extras/config-templates/", "/core/config-revisions/"]:
    print(kind, len(items(kind)))
print("## sites")
for s in items("/dcim/sites/?slug=lab-hq&slug=lab-branch"):
    print(s["slug"], s["name"], s["status"]["value"])
print("## devices")
for d in items("/dcim/devices/?name__isw=lab-rtr-"):
    print(d["name"], d["status"]["value"], d["site"]["slug"])
print("## ips")
for ip in items("/ipam/ip-addresses/?q=10.10.0."):
    print(ip["address"], ip["status"]["value"], ip["dns_name"])
