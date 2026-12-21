#!/usr/bin/env python3
"""Scans the lab's vTM 22.7R1 (https, a self-signed certificate) with
apps.ivanti-vtm and checks it reports CVE-2024-7593 (firm: the admin
wizard's local users page served without a session with error=1). Pass
yawast's path as the first argument, or have it on PATH."""
import json, os, shutil, ssl, subprocess, sys, tempfile, time, urllib.request

URL = "https://127.0.0.1:10975/"
WANT = {"app.ivanti-vtm.cve-2024-7593": "firm"}

yawast = sys.argv[1] if len(sys.argv) > 1 else shutil.which("yawast")
if not yawast:
    raise SystemExit("yawast not found (pass its path)")
insecure = ssl.create_default_context()
insecure.check_hostname, insecure.verify_mode = False, ssl.CERT_NONE
for _ in range(60):
    try:
        with urllib.request.urlopen(URL + "apps/zxtm/login.cgi", timeout=10, context=insecure) as r:
            if r.status == 200:
                break
    except OSError:
        pass
    time.sleep(5)

d = tempfile.mkdtemp()
out = os.path.join(d, "vtm.json")
subprocess.run([yawast, "scan", URL, "--checks", "recon.root,apps.ivanti-vtm", "--format", "json", "--output", out],
               stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
got = {f["rule_id"]: f["confidence"] for f in json.load(open(out))["findings"] if f["rule_id"].startswith("app.ivanti-vtm.")}
shutil.rmtree(d)
print(f"22.7R1: {got or 'nothing'}{'' if got == WANT else '   <-- UNEXPECTED'}")
raise SystemExit(0 if got == WANT else 1)
