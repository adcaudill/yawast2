#!/usr/bin/env python3
"""Sets the lab's PaperCut servers up (setup.py walks the wizard, if it's
still showing), scans each with apps.papercut, and checks: 22.0.8 reports
CVE-2023-27350 (the wizard's Setup Complete page served without a
session; certain), CVE-2023-27351 (firm, fixed in the same releases) and
CVE-2026-81578 and CVE-2026-82078 (firm, from a build older than 24.0);
22.1.1 the 2026 pair only. Pass yawast's path as the first argument, or
have it on PATH."""
import json, os, shutil, subprocess, sys, tempfile, time, urllib.request

HERE = os.path.dirname(os.path.abspath(__file__))
SETUP, FILTER = "app.papercut.cve-2023-27350", "app.papercut.cve-2023-27351"
Y26 = ["app.papercut.cve-2026-81578", "app.papercut.cve-2026-82078"]
TARGETS = [  # name, URL, findings
    ("22.0.8", "http://127.0.0.1:10970", sorted([SETUP, FILTER] + Y26)),
    ("22.1.1", "http://127.0.0.1:10971", Y26),
]

yawast = sys.argv[1] if len(sys.argv) > 1 else shutil.which("yawast")
if not yawast:
    raise SystemExit("yawast not found (pass its path)")


def up(url):
    try:
        with urllib.request.urlopen(url + "/app", timeout=10) as r:
            return r.status == 200
    except OSError:
        return False


for _ in range(60):
    if all(up(u) for _, u, _ in TARGETS):
        break
    time.sleep(5)
subprocess.run([sys.executable, os.path.join(HERE, "setup.py")] + [u for _, u, _ in TARGETS], check=True)

d = tempfile.mkdtemp()
ok = True
for name, url, want in TARGETS:
    out = os.path.join(d, name + ".json")
    subprocess.run([yawast, "scan", url + "/", "--checks", "recon.root,apps.papercut", "--format", "json", "--output", out],
                   stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    got = sorted(f["rule_id"] for f in json.load(open(out))["findings"] if f["rule_id"].startswith("app.papercut."))
    good = got == want
    ok = ok and good
    print(f"{name}: {got or 'nothing'}{'' if good else '   <-- UNEXPECTED'}")
shutil.rmtree(d)
raise SystemExit(0 if ok else 1)
