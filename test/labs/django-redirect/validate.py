#!/usr/bin/env python3
"""Scans the lab's Django apps (at once) with inject.redirect and checks:
2.0.7 reports an open redirect in the path (CVE-2018-14574: //host sent to
//host/), 2.0.8 nothing. Pass yawast's path as the first argument, or have
it on PATH."""
import json, os, shutil, subprocess, sys, tempfile, time, urllib.request

RULE = "inject.redirect.open"
TARGETS = [("Django 2.0.7", "http://127.0.0.1:9451/", True), ("Django 2.0.8", "http://127.0.0.1:9452/", False)]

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
    if all(up(u) for _, u, _ in TARGETS):
        break
    time.sleep(2)

d = tempfile.mkdtemp()
procs = []
for name, url, vulnerable in TARGETS:
    out = os.path.join(d, "".join(c if c.isalnum() else "_" for c in name) + ".json")
    p = subprocess.Popen([yawast, "scan", url, "--checks", "recon.root,inject.redirect", "--format", "json", "--output", out],
                         stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    procs.append((name, vulnerable, p, out))
ok = True
for name, vulnerable, p, out in procs:
    p.wait()
    got = sorted({f["rule_id"] for f in json.load(open(out))["findings"]
                  if f["rule_id"] == RULE and f["location"].get("parameter_in") == "path"})
    good = got == ([RULE] if vulnerable else [])
    ok = ok and good
    print(f"{name}: {got or 'nothing'}{'' if good else '   <-- UNEXPECTED'}")
shutil.rmtree(d)
raise SystemExit(0 if ok else 1)
