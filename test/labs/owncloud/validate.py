#!/usr/bin/env python3
"""Scans the lab's ownCloud servers (at once) with apps.owncloud-graphapi
and apps.owncloud-signed-url, and checks: 10.12.1 reports CVE-2023-49103
(graphapi's phpinfo() page through /.css) and CVE-2023-49105 (admin's
files through a URL pre-signed with an empty key), without the admin
password anywhere in the report; 10.13.4 nothing. Pass yawast's path as the first argument, or have it on PATH."""
import json, os, shutil, subprocess, sys, tempfile, time, urllib.request

RULES = ["app.owncloud.cve-2023-49103", "app.owncloud.cve-2023-49105"]
TARGETS = [("10.12.1", "http://127.0.0.1:10041/", True), ("10.13.4", "http://127.0.0.1:10042/", False)]

yawast = sys.argv[1] if len(sys.argv) > 1 else shutil.which("yawast")
if not yawast:
    raise SystemExit("yawast not found (pass its path)")


def up(url):
    try:
        with urllib.request.urlopen(url + "status.php", timeout=10) as r:
            return r.status == 200
    except OSError:
        return False


for _ in range(120):
    if all(up(u) for _, u, _ in TARGETS):
        break
    time.sleep(2)

d = tempfile.mkdtemp()
procs = []
for name, url, vulnerable in TARGETS:
    out = os.path.join(d, "".join(c if c.isalnum() else "_" for c in name) + ".json")
    p = subprocess.Popen([yawast, "scan", url, "--checks", "recon.root,apps.owncloud-graphapi,apps.owncloud-signed-url", "--format", "json", "--output", out],
                         stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    procs.append((name, vulnerable, p, out))
ok = True
for name, vulnerable, p, out in procs:
    p.wait()
    report = open(out).read()
    got = sorted({f["rule_id"] for f in json.loads(report)["findings"] if f["rule_id"] in RULES})
    good = got == (RULES if vulnerable else []) and "lab-only-admin-password" not in report
    ok = ok and good
    print(f"{name}: {got or 'nothing'}{'' if good else '   <-- UNEXPECTED'}")
shutil.rmtree(d)
raise SystemExit(0 if ok else 1)
