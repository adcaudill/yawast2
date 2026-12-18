#!/usr/bin/env python3
"""Scans the lab's Joomla sites (at once) with apps.joomla-api and checks:
4.2.7 reports CVE-2023-23752 (the configuration listed to an anonymous
request with public=true), without the database password anywhere in the
report; 4.2.8 nothing. Pass yawast's path as the first argument, or have
it on PATH."""
import json, os, shutil, subprocess, sys, tempfile, time, urllib.request

RULE = "app.joomla.cve-2023-23752"
TARGETS = [("4.2.7", "http://127.0.0.1:9401/", True), ("4.2.8", "http://127.0.0.1:9402/", False)]

yawast = sys.argv[1] if len(sys.argv) > 1 else shutil.which("yawast")
if not yawast:
    raise SystemExit("yawast not found (pass its path)")


def up(url):
    try:
        with urllib.request.urlopen(url, timeout=10) as r:
            return r.status == 200
    except OSError:
        return False


for _ in range(150):  # each site installs itself on first start
    if all(up(u) for _, u, _ in TARGETS):
        break
    time.sleep(2)

d = tempfile.mkdtemp()
procs = []
for name, url, vulnerable in TARGETS:
    out = os.path.join(d, "".join(c if c.isalnum() else "_" for c in name) + ".json")
    p = subprocess.Popen([yawast, "scan", url, "--checks", "recon.root,apps.joomla-api", "--format", "json", "--output", out],
                         stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    procs.append((name, vulnerable, p, out))
ok = True
for name, vulnerable, p, out in procs:
    p.wait()
    report = open(out).read()
    got = sorted({f["rule_id"] for f in json.loads(report)["findings"] if f["rule_id"] == RULE})
    good = got == ([RULE] if vulnerable else []) and "lab-only-db-password" not in report
    ok = ok and good
    print(f"{name}: {got or 'nothing'}{'' if good else '   <-- UNEXPECTED'}")
shutil.rmtree(d)
raise SystemExit(0 if ok else 1)
