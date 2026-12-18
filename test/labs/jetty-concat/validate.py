#!/usr/bin/env python3
"""Scans the lab's Jetty servers (at once) with apps.jetty-concat and
checks: 9.4.40 reports CVE-2021-28169 (WEB-INF/web.xml through
ConcatServlet with the W encoded twice), 9.4.43 nothing, whether its
version rules the check out (selected by pattern) or it runs (named
exactly). Pass yawast's path as the first argument, or have it on PATH."""
import json, os, shutil, subprocess, sys, tempfile, time, urllib.request

RULE = "app.jetty.cve-2021-28169"
TARGETS = [("9.4.40", "http://127.0.0.1:10051/", "apps.jetty-c*", True),
           ("9.4.43", "http://127.0.0.1:10052/", "apps.jetty-c*", False),
           ("9.4.43, check named", "http://127.0.0.1:10052/", "apps.jetty-concat", False)]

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
