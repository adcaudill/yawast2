#!/usr/bin/env python3
"""Completes setup on the lab's Metabase servers (if not done yet), scans
them (at once) with apps.metabase, and checks: 0.46.6 reports
CVE-2023-38646 (after setup, its setup token still opens
/api/setup/validate); 0.46.6.1 reports nothing ("Instance already
initialized"). Pass yawast's path as the first argument, or have it on
PATH."""
import json, os, shutil, subprocess, sys, tempfile, time, urllib.error, urllib.request

RULE = "app.metabase.cve-2023-38646"
TARGETS = [("0.46.6", "http://127.0.0.1:9991/", True), ("0.46.6.1", "http://127.0.0.1:9992/", False)]

yawast = sys.argv[1] if len(sys.argv) > 1 else shutil.which("yawast")
if not yawast:
    raise SystemExit("yawast not found (pass its path)")


def props(url):
    with urllib.request.urlopen(url + "api/session/properties", timeout=10) as r:
        return json.load(r)


for _ in range(150):  # Metabase takes a few minutes to start
    try:
        for _, u, _ in TARGETS:
            props(u)
        break
    except (OSError, ValueError):
        time.sleep(4)
for _, u, _ in TARGETS:
    p = props(u)
    if p.get("has-user-setup"):
        continue
    body = json.dumps({"token": p["setup-token"], "prefs": {"site_name": "lab", "allow_tracking": False},
                       "user": {"first_name": "Lab", "last_name": "Admin", "email": "admin@lab.test",
                                "password": "Lab-only-p4ssword!", "site_name": "lab"}}).encode()
    req = urllib.request.Request(u + "api/setup", data=body, headers={"Content-Type": "application/json"})
    urllib.request.urlopen(req, timeout=60).read()

d = tempfile.mkdtemp()
procs = []
for name, url, vulnerable in TARGETS:
    out = os.path.join(d, name + ".json")
    p = subprocess.Popen([yawast, "scan", url, "--checks", "recon.root,apps.metabase", "--format", "json", "--output", out],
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
