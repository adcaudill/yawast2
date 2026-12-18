#!/usr/bin/env python3
"""Scans the lab's ActiveMQ consoles (at once) with apps.activemq-api and
checks: 6.1.1 reports CVE-2024-32114 (Jolokia's version without
credentials), 6.1.2 nothing (credentials asked for). Pass yawast's path as
the first argument, or have it on PATH."""
import json, os, shutil, subprocess, sys, tempfile, time, urllib.request

RULE = "app.activemq.cve-2024-32114"
TARGETS = [("6.1.1", "http://127.0.0.1:9251/", True), ("6.1.2", "http://127.0.0.1:9252/", False)]

yawast = sys.argv[1] if len(sys.argv) > 1 else shutil.which("yawast")
if not yawast:
    raise SystemExit("yawast not found (pass its path)")


def up(url):
    try:
        with urllib.request.urlopen(url + "admin/", timeout=10) as r:
            return r.status == 200
    except urllib.error.HTTPError as e:
        return e.code == 401  # 6.1.2 asks for credentials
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
    p = subprocess.Popen([yawast, "scan", url, "--checks", "recon.root,apps.activemq-api", "--format", "json", "--output", out],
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
