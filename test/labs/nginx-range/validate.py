#!/usr/bin/env python3
"""Scans the lab's caching nginx servers (at once) with apps.nginx-range
and checks: 1.13.2 reports CVE-2017-7529 (the cache file's key read
before the body), 1.13.3 nothing, whether its version rules the check
out (selected by pattern) or it runs (named exactly). Pass yawast's path
as the first argument, or have it on PATH."""
import json, os, shutil, subprocess, sys, tempfile, time, urllib.request

RULE = "app.nginx.cve-2017-7529"
TARGETS = [("1.13.2", "http://127.0.0.1:9321/", "apps.nginx*", True),
           ("1.13.3", "http://127.0.0.1:9322/", "apps.nginx*", False),
           ("1.13.3, check named", "http://127.0.0.1:9322/", "apps.nginx-range", False)]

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
