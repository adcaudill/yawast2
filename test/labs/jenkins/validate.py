#!/usr/bin/env python3
"""Scans the lab's Jenkins servers (at once) with apps.jenkins-cli and
checks: 2.441 reports CVE-2024-23897 (who-am-i @/proc/sys/kernel/ostype
named "Linux"); 2.442 reports nothing, whether its version rules the check
out (selected by pattern) or it runs (named exactly). Pass yawast's path as
the first argument, or have it on PATH."""
import json, os, shutil, subprocess, sys, tempfile, time, urllib.request

RULE = "app.jenkins.cve-2024-23897"
SCANS = [("2.441", "http://127.0.0.1:9961/", "apps.jenkins*", True),
         ("2.442", "http://127.0.0.1:9962/", "apps.jenkins*", False),
         ("2.442, check named", "http://127.0.0.1:9962/", "apps.jenkins-cli", False)]

yawast = sys.argv[1] if len(sys.argv) > 1 else shutil.which("yawast")
if not yawast:
    raise SystemExit("yawast not found (pass its path)")


def up(url):
    try:
        with urllib.request.urlopen(url + "login", timeout=10) as r:
            return r.status == 200
    except OSError:
        return False


for _ in range(90):
    if all(up(u) for _, u, _, _ in SCANS):
        break
    time.sleep(2)

d = tempfile.mkdtemp()
procs = []
for name, url, check, vulnerable in SCANS:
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
