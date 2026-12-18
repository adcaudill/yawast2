#!/usr/bin/env python3
"""Scans the lab's GlassFish servers (at once) with
apps.glassfish-traversal and checks: 4.1's admin listener reports
CVE-2017-1000028 (/etc/passwd through overlong UTF-8 dots), scanned
directly and through its application port (the check tries port 4848);
5.1 nothing. Pass yawast's path as the first argument, or have it on
PATH."""
import json, os, shutil, ssl, subprocess, sys, tempfile, time, urllib.request

RULE = "app.glassfish.cve-2017-1000028"
TARGETS = [("4.1, admin listener", "https://127.0.0.1:9351/", True),
           ("4.1, application port (admin on 4848)", "http://127.0.0.1:9353/", True),
           ("5.1, admin listener", "https://127.0.0.1:9352/", False)]

yawast = sys.argv[1] if len(sys.argv) > 1 else shutil.which("yawast")
if not yawast:
    raise SystemExit("yawast not found (pass its path)")


CTX = ssl._create_unverified_context()


def up(url):
    try:
        with urllib.request.urlopen(url, timeout=10, context=CTX) as r:
            return r.status == 200
    except OSError:
        return False


for _ in range(150):  # the admin console takes a few minutes to deploy
    if all(up(u) for _, u, _ in TARGETS):
        break
    time.sleep(2)

d = tempfile.mkdtemp()
procs = []
for name, url, vulnerable in TARGETS:
    out = os.path.join(d, "".join(c if c.isalnum() else "_" for c in name) + ".json")
    p = subprocess.Popen([yawast, "scan", url, "--checks", "recon.root,apps.glassfish-traversal", "--format", "json", "--output", out],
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
