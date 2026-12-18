#!/usr/bin/env python3
"""Scans the lab's APISIX gateways (at once) with apps.apisix and checks:
the one with the default keys reports CVE-2020-13945 (the Admin API listed
the routes with the default admin key); the one with a key of its own
reports nothing. Pass yawast's path as the first argument, or have it on
PATH."""
import json, os, shutil, subprocess, sys, tempfile, time, urllib.request

RULE = "app.apisix.cve-2020-13945"
TARGETS = [("default keys", "http://127.0.0.1:9981/", True), ("its own key", "http://127.0.0.1:9982/", False)]

yawast = sys.argv[1] if len(sys.argv) > 1 else shutil.which("yawast")
if not yawast:
    raise SystemExit("yawast not found (pass its path)")


def up(url):
    try:
        urllib.request.urlopen(url + "apisix/admin/routes", timeout=10)
    except urllib.error.HTTPError as e:
        return e.code == 401
    except OSError:
        return False
    return False


for _ in range(60):
    if all(up(u) for _, u, _ in TARGETS):
        break
    time.sleep(2)

d = tempfile.mkdtemp()
procs = []
for name, url, vulnerable in TARGETS:
    out = os.path.join(d, "".join(c if c.isalnum() else "_" for c in name) + ".json")
    p = subprocess.Popen([yawast, "scan", url, "--checks", "recon.root,apps.apisix", "--format", "json", "--output", out],
                         stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    procs.append((name, vulnerable, p, out))
ok = True
for name, vulnerable, p, out in procs:
    p.wait()
    got = sorted({f["rule_id"] for f in json.load(open(out))["findings"] if f["rule_id"] == RULE})
    good = got == ([RULE] if vulnerable else [])
    ok = ok and good
    print(f"{name}: {got or 'nothing'}{'' if good else '   <-- UNEXPECTED'}")
shutil.rmtree(d)
raise SystemExit(0 if ok else 1)
