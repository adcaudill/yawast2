#!/usr/bin/env python3
"""Scans the lab's ServiceDesk Plus builds with apps.manageengine-sdp and
checks: 11305 reports CVE-2021-44077 (firm, from the build its login page
stamps on its assets); 11306 nothing. Pass yawast's path as the first
argument, or have it on PATH."""
import json, os, shutil, subprocess, sys, tempfile, time, urllib.request

TARGETS = [("11305", "http://127.0.0.1:11000/", {"app.manageengine-sdp.cve-2021-44077": "firm"}),
           ("11306", "http://127.0.0.1:11001/", {})]

yawast = sys.argv[1] if len(sys.argv) > 1 else shutil.which("yawast")
if not yawast:
    raise SystemExit("yawast not found (pass its path)")


def up(url):
    try:
        with urllib.request.urlopen(url, timeout=10) as r:
            return b"ServiceDesk Plus" in r.read()
    except OSError:
        return False


for _ in range(80):  # its first start sets up the bundled database: several minutes
    if all(up(u) for _, u, _ in TARGETS):
        break
    time.sleep(15)

d = tempfile.mkdtemp()
ok = True
for name, url, want in TARGETS:
    out = os.path.join(d, name + ".json")
    subprocess.run([yawast, "scan", url, "--checks", "recon.root,apps.manageengine-sdp", "--format", "json", "--output", out],
                   stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    got = {f["rule_id"]: f["confidence"] for f in json.load(open(out))["findings"] if f["rule_id"].startswith("app.manageengine-sdp.")}
    good = got == want
    ok = ok and good
    print(f"build {name}: {got or 'nothing'}{'' if good else '   <-- UNEXPECTED'}")
shutil.rmtree(d)
raise SystemExit(0 if ok else 1)
