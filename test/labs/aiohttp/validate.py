#!/usr/bin/env python3
"""Scans the lab's aiohttp apps (at once) with apps.aiohttp-static and
checks: 3.9.1 reports CVE-2024-23334 (/etc/passwd through ../ from the
static route), 3.9.2 nothing, whether its version (the Server header)
rules the check out (selected by pattern) or it runs (named exactly).
Pass yawast's path as the first argument, or have it on PATH."""
import json, os, shutil, subprocess, sys, tempfile, time, urllib.request

RULE = "app.aiohttp.cve-2024-23334"
TARGETS = [("3.9.1", "http://127.0.0.1:9221/", "apps.aiohttp*", True),
           ("3.9.2", "http://127.0.0.1:9222/", "apps.aiohttp*", False),
           ("3.9.2, check named", "http://127.0.0.1:9222/", "apps.aiohttp-static", False)]

yawast = sys.argv[1] if len(sys.argv) > 1 else shutil.which("yawast")
if not yawast:
    raise SystemExit("yawast not found (pass its path)")


def up(url):
    try:
        with urllib.request.urlopen(url, timeout=10) as r:
            return r.status == 200
    except OSError:
        return False


for _ in range(60):
    if all(up(u) for _, u, _, _ in TARGETS):
        break
    time.sleep(2)

d = tempfile.mkdtemp()
procs = []
for name, url, check, vulnerable in TARGETS:
    out = os.path.join(d, "".join(c if c.isalnum() else "_" for c in name) + ".json")
    p = subprocess.Popen([yawast, "scan", url, "--checks", "recon.root," + check, "--format", "json", "--output", out],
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
