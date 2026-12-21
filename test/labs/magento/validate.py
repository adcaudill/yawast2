#!/usr/bin/env python3
"""Scans the lab's Magento 2.4.7 with apps.magento, without and with
--oob (the lab's interactsh-server), and checks: nothing without --oob
(the XML's only effect is the fetch); CVE-2024-34102 (certain) with it,
from the server fetching the DTD an address's XML named. Pass yawast's
path as the first argument, or have it on PATH."""
import json, os, shutil, subprocess, sys, tempfile, time, urllib.request

URL = "http://127.0.0.1:10997/"
OOB = ["--oob", "http://127.0.0.1:10996", "--oob-domain", "oast.lab", "--oob-token", "lab-only-oob-token", "--oob-wait", "15s"]
RULE = "app.magento.cve-2024-34102"

yawast = sys.argv[1] if len(sys.argv) > 1 else shutil.which("yawast")
if not yawast:
    raise SystemExit("yawast not found (pass its path)")
for _ in range(120):  # Magento installs itself on first start: several minutes
    try:
        req = urllib.request.Request(URL + "rest/V1/directory/currency", headers={"Accept": "application/json"})
        with urllib.request.urlopen(req, timeout=10) as r:
            if r.status == 200:
                break
    except OSError:
        pass
    time.sleep(10)

d = tempfile.mkdtemp()
ok = True
for label, extra, want in (("no --oob", [], {}), ("--oob", OOB, {RULE: "certain"})):
    out = os.path.join(d, label.replace(" ", "_") + ".json")
    subprocess.run([yawast, "scan", URL, "--checks", "recon.root,apps.magento", "--format", "json", "--output", out] + extra,
                   stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    got = {f["rule_id"]: f["confidence"] for f in json.load(open(out))["findings"] if f["rule_id"].startswith("app.magento.")}
    good = got == want
    ok = ok and good
    print(f"2.4.7, {label}: {got or 'nothing'}{'' if good else '   <-- UNEXPECTED'}")
shutil.rmtree(d)
raise SystemExit(0 if ok else 1)
