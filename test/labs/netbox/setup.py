#!/usr/bin/env python3
"""Sets up the NetBox lab through its API (the superuser, scanadmin /
Scan-pass-12345, comes from compose.yaml): sites, a manufacturer, device
types and roles, devices, prefixes and IP addresses, and a user (alice /
Alice-pass-12345) who may only view. Idempotent."""
import json
import urllib.error
import urllib.request

BASE = "http://127.0.0.1:9003/api"
TOKEN = "0123456789abcdef0123456789abcdef01234567"


def call(method, path, body=None):
    req = urllib.request.Request(BASE + path, method=method, data=json.dumps(body).encode() if body is not None else None,
                                 headers={"Content-Type": "application/json", "Accept": "application/json",
                                          "Authorization": "Token " + TOKEN})
    with urllib.request.urlopen(req, timeout=60) as r:
        out = r.read()
    return json.loads(out) if out else None


if call("GET", "/dcim/sites/?slug=lab-hq")["count"]:
    print("already set up")
    raise SystemExit
sites = [call("POST", "/dcim/sites/", {"name": n, "slug": s, "status": "active"})["id"]
         for n, s in [("Lab HQ", "lab-hq"), ("Lab Branch", "lab-branch")]]
mfr = call("POST", "/dcim/manufacturers/", {"name": "Xenon Networks", "slug": "xenon"})["id"]
dt = call("POST", "/dcim/device-types/", {"manufacturer": mfr, "model": "XR-100", "slug": "xr-100"})["id"]
role = call("POST", "/dcim/device-roles/", {"name": "Router", "slug": "router", "color": "ff0000"})["id"]
for i, site in enumerate(sites + sites):
    call("POST", "/dcim/devices/", {"name": f"lab-rtr-{i + 1}", "device_type": dt, "role": role, "site": site, "status": "active"})
call("POST", "/ipam/prefixes/", {"prefix": "10.10.0.0/24", "status": "active"})
for n in range(1, 6):
    call("POST", "/ipam/ip-addresses/", {"address": f"10.10.0.{n}/24", "status": "active", "dns_name": f"host{n}.lab.example"})
alice = call("POST", "/users/users/", {"username": "alice", "password": "Alice-pass-12345", "email": "alice@example.com"})["id"]
call("POST", "/users/permissions/", {"name": "view all", "object_types": ["dcim.site", "dcim.device", "ipam.ipaddress"],
                                      "actions": ["view"], "users": [alice]})
print("set up: sign in at http://127.0.0.1:9003/login/ as scanadmin")
