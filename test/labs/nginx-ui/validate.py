#!/usr/bin/env python3
"""Scans the lab's Nginx UI servers (at once) with apps.nginx-ui and
checks: 2.3.2 reports CVE-2026-27944 (/api/backup without credentials),
its X-Backup-Security key redacted in the report; 2.3.3 nothing. Pass
yawast's path as the first argument, or have it on PATH."""
import json, os, shutil, subprocess, sys, tempfile, time, urllib.request

RULE = "app.nginx-ui.cve-2026-27944"
TARGETS = [("2.3.2", "http://127.0.0.1:10081/", True), ("2.3.3", "http://127.0.0.1:10082/", False)]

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
    p = subprocess.Popen([yawast, "scan", url, "--checks", "recon.root,apps.nginx-ui", "--format", "json", "--output", out],
                         stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    procs.append((name, vulnerable, p, out))
ok = True
for name, vulnerable, p, out in procs:
    p.wait()
    findings = [f for f in json.load(open(out))["findings"] if f["rule_id"] == RULE]
    got = sorted({f["rule_id"] for f in findings})
    keys = [v for f in findings for v in (f["evidence"].get("response") or {}).get("headers", {}).get("X-Backup-Security", [])]
    good = got == ([RULE] if vulnerable else []) and all(v.startswith("(redacted") for v in keys)
    ok = ok and good
    print(f"{name}: {got or 'nothing'}{'' if good else '   <-- UNEXPECTED'}")
shutil.rmtree(d)
raise SystemExit(0 if ok else 1)
