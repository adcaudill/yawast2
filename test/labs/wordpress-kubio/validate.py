#!/usr/bin/env python3
"""Scans the lab's WordPress sites (at once) with apps.wordpress-kubio and
checks: the one with Kubio 2.5.1 reports CVE-2025-2294 (the home page
included /etc/passwd), the one with 2.5.2 nothing. Pass yawast's path as
the first argument, or have it on PATH."""
import json, os, shutil, subprocess, sys, tempfile, time, urllib.request

RULE = "app.wordpress.cve-2025-2294"
TARGETS = [("Kubio 2.5.1", "http://127.0.0.1:10201/", True), ("Kubio 2.5.2", "http://127.0.0.1:10202/", False)]

yawast = sys.argv[1] if len(sys.argv) > 1 else shutil.which("yawast")
if not yawast:
    raise SystemExit("yawast not found (pass its path)")


def up(url):
    try:
        with urllib.request.urlopen(url + "wp-content/plugins/kubio/readme.txt", timeout=10) as r:
            return r.status == 200
    except OSError:
        return False


for _ in range(120):  # the setup installs WordPress and Kubio first
    if all(up(u) for _, u, _ in TARGETS):
        break
    time.sleep(2)

d = tempfile.mkdtemp()
procs = []
for name, url, vulnerable in TARGETS:
    out = os.path.join(d, "".join(c if c.isalnum() else "_" for c in name) + ".json")
    p = subprocess.Popen([yawast, "scan", url, "--checks", "recon.root,apps.wordpress-kubio", "--format", "json", "--output", out],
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
