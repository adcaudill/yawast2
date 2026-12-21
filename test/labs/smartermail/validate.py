#!/usr/bin/env python3
"""Scans the lab's SmarterMail build 9406 with apps.smartermail and checks
it reports CVE-2025-52691, CVE-2026-23760 and CVE-2026-24423 (firm, from
/api/v1/licensing/about's build). Pass yawast's path as the first
argument, or have it on PATH."""
import json, os, shutil, subprocess, sys, tempfile, time, urllib.request

URL = "http://127.0.0.1:10979/"
WANT = {r: "firm" for r in ("app.smartermail.cve-2025-52691", "app.smartermail.cve-2026-23760", "app.smartermail.cve-2026-24423")}

yawast = sys.argv[1] if len(sys.argv) > 1 else shutil.which("yawast")
if not yawast:
    raise SystemExit("yawast not found (pass its path)")
for _ in range(60):
    try:
        with urllib.request.urlopen(URL + "api/v1/licensing/about", timeout=10) as r:
            if r.status == 200:
                break
    except OSError:
        pass
    time.sleep(5)

d = tempfile.mkdtemp()
out = os.path.join(d, "smartermail.json")
subprocess.run([yawast, "scan", URL, "--checks", "recon.root,apps.smartermail", "--format", "json", "--output", out],
               stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
got = {f["rule_id"]: f["confidence"] for f in json.load(open(out))["findings"] if f["rule_id"].startswith("app.smartermail.")}
shutil.rmtree(d)
print(f"build 9406: {dict(sorted(got.items())) or 'nothing'}{'' if got == WANT else '   <-- UNEXPECTED'}")
raise SystemExit(0 if got == WANT else 1)
