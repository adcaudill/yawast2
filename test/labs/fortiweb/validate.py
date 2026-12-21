#!/usr/bin/env python3
"""Scans the lab's FortiWeb 7.6.3 (https, a self-signed certificate) with
apps.fortiweb and checks it reports CVE-2025-64446 (firm: fwbcgi answered
through the REST API's path and ../, where it refuses a direct request
and the API wants a sign-in). Pass yawast's path as the first argument,
or have it on PATH."""
import json, os, shutil, ssl, subprocess, sys, tempfile, time, urllib.request

URL = "https://127.0.0.1:10976/"
WANT = {"app.fortiweb.cve-2025-64446": "firm"}

yawast = sys.argv[1] if len(sys.argv) > 1 else shutil.which("yawast")
if not yawast:
    raise SystemExit("yawast not found (pass its path)")
insecure = ssl.create_default_context()
insecure.check_hostname, insecure.verify_mode = False, ssl.CERT_NONE
for _ in range(90):  # a few minutes to start
    try:
        with urllib.request.urlopen(URL, timeout=10, context=insecure) as r:
            if r.status == 200:
                break
    except OSError:
        pass
    time.sleep(5)

d = tempfile.mkdtemp()
out = os.path.join(d, "fortiweb.json")
subprocess.run([yawast, "scan", URL, "--checks", "recon.root,apps.fortiweb", "--format", "json", "--output", out],
               stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
got = {f["rule_id"]: f["confidence"] for f in json.load(open(out))["findings"] if f["rule_id"].startswith("app.fortiweb.")}
shutil.rmtree(d)
print(f"7.6.3: {got or 'nothing'}{'' if got == WANT else '   <-- UNEXPECTED'}")
raise SystemExit(0 if got == WANT else 1)
