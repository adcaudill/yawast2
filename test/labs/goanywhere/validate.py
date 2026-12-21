#!/usr/bin/env python3
"""Scans the lab's GoAnywhere MFT 7.8.0 with apps.goanywhere and checks it
reports CVE-2025-10035 (firm, from the title's version) and not
CVE-2023-0669 (fixed in 7.1.2). Pass yawast's path as the first argument,
or have it on PATH."""
import json, os, shutil, subprocess, sys, tempfile, time, urllib.request

URL = "http://127.0.0.1:10978/"
WANT = {"app.goanywhere.cve-2025-10035": "firm"}

yawast = sys.argv[1] if len(sys.argv) > 1 else shutil.which("yawast")
if not yawast:
    raise SystemExit("yawast not found (pass its path)")
for _ in range(90):  # a few minutes to start
    try:
        with urllib.request.urlopen(URL + "goanywhere/license/Unlicensed.xhtml", timeout=10) as r:
            if r.status == 200:
                break
    except OSError:
        pass
    time.sleep(5)

d = tempfile.mkdtemp()
out = os.path.join(d, "goanywhere.json")
subprocess.run([yawast, "scan", URL, "--checks", "recon.root,apps.goanywhere", "--format", "json", "--output", out],
               stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
got = {f["rule_id"]: f["confidence"] for f in json.load(open(out))["findings"] if f["rule_id"].startswith("app.goanywhere.")}
shutil.rmtree(d)
print(f"7.8.0: {got or 'nothing'}{'' if got == WANT else '   <-- UNEXPECTED'}")
raise SystemExit(0 if got == WANT else 1)
