#!/usr/bin/env python3
"""Scans the lab's mongo-express servers (at once, with its basic
authentication, admin / pass) with apps.mongo-express and checks: 0.53.0
reports CVE-2019-10758 (checkValid's document reached process through
Function), 0.54.0 nothing. Pass yawast's path as the first argument, or
have it on PATH."""
import json, os, shutil, subprocess, sys, tempfile, time, urllib.request

RULE = "app.mongo-express.cve-2019-10758"
TARGETS = [("0.53.0", "http://127.0.0.1:10291/", True), ("0.54.0", "http://127.0.0.1:10292/", False)]

yawast = sys.argv[1] if len(sys.argv) > 1 else shutil.which("yawast")
if not yawast:
    raise SystemExit("yawast not found (pass its path)")


def up(url):
    try:
        req = urllib.request.Request(url, headers={"Authorization": "Basic YWRtaW46cGFzcw=="})
        with urllib.request.urlopen(req, timeout=10) as r:
            return r.status == 200
    except OSError:
        return False


for _ in range(60):
    if all(up(u) for _, u, _ in TARGETS):
        break
    time.sleep(2)

d = tempfile.mkdtemp()
procs = []
for name, url, vulnerable in TARGETS:
    out = os.path.join(d, "".join(c if c.isalnum() else "_" for c in name) + ".json")
    p = subprocess.Popen([yawast, "scan", url, "-H", "Authorization: Basic YWRtaW46cGFzcw==", "--checks", "recon.root,apps.mongo-express", "--format", "json", "--output", out],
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
