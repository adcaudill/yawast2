#!/usr/bin/env python3
"""Scans the lab's Rails apps (at once) with apps.sprockets and checks:
Sprockets 3.7.1 reports CVE-2018-3760 (/etc/passwd as an asset, through
%252e%252e from a load path), 3.7.2 nothing. Pass yawast's path as the
first argument, or have it on PATH."""
import json, os, shutil, subprocess, sys, tempfile, time, urllib.request

RULE = "app.sprockets.cve-2018-3760"
TARGETS = [("Sprockets 3.7.1", "http://127.0.0.1:9381/", True), ("Sprockets 3.7.2", "http://127.0.0.1:9382/", False)]

yawast = sys.argv[1] if len(sys.argv) > 1 else shutil.which("yawast")
if not yawast:
    raise SystemExit("yawast not found (pass its path)")


def up(url):
    try:
        with urllib.request.urlopen(url, timeout=10) as r:
            return r.status == 200
    except OSError:
        return False


for _ in range(90):
    if all(up(u) for _, u, _ in TARGETS):
        break
    time.sleep(2)

d = tempfile.mkdtemp()
procs = []
for name, url, vulnerable in TARGETS:
    out = os.path.join(d, "".join(c if c.isalnum() else "_" for c in name) + ".json")
    p = subprocess.Popen([yawast, "scan", url, "--checks", "recon.root,apps.sprockets", "--format", "json", "--output", out],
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
