#!/usr/bin/env python3
"""Scans the lab's OFBiz servers (at once) with apps.ofbiz-ssrf, with and
without --oob (the lab's interactsh-server), and checks: with --oob,
18.12.15 reports CVE-2024-45507 (StatsSinceStart fetched the out-of-band
URL), certain; 18.12.16 nothing; and without --oob, nothing anywhere (the
check needs it). With apps.ofbiz-datafile, 18.12.15 also reports
CVE-2024-45195 (viewdatafile's page through forgotPassword without a
login, firm) either way; 18.12.16 nothing. Pass yawast's path as the first argument, or have it on
PATH."""
import json, os, shutil, ssl, subprocess, sys, tempfile, time, urllib.request

RULE, DATAFILE = "app.ofbiz.cve-2024-45507", "app.ofbiz.cve-2024-45195"
OOB = ["--oob", "http://127.0.0.1:10130", "--oob-domain", "oast.example.com", "--oob-token", "lab-only-oob-token", "--oob-wait", "15s"]
TARGETS = [("18.12.15", "https://127.0.0.1:10131/", True), ("18.12.16", "https://127.0.0.1:10132/", False)]

yawast = sys.argv[1] if len(sys.argv) > 1 else shutil.which("yawast")
if not yawast:
    raise SystemExit("yawast not found (pass its path)")
insecure = ssl._create_unverified_context()


def up(url):
    try:
        with urllib.request.urlopen(url + "webtools/control/main", timeout=10, context=insecure) as r:
            return r.status == 200
    except OSError:
        return False


for _ in range(150):  # OFBiz takes a few minutes to start
    if all(up(u) for _, u, _ in TARGETS):
        break
    time.sleep(4)
else:
    raise SystemExit("not every OFBiz server is up")

d = tempfile.mkdtemp()
procs = []
for name, url, vulnerable in TARGETS:
    for oob in (False, True):
        label = f"{name}, {'--oob' if oob else 'no --oob'}"
        out = os.path.join(d, "".join(c if c.isalnum() else "_" for c in label) + ".json")
        args = [yawast, "scan", url, "--checks", "recon.root,apps.ofbiz-ssrf,apps.ofbiz-datafile", "--format", "json", "--output", out] + (OOB if oob else [])
        procs.append((label, vulnerable, oob, subprocess.Popen(args, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL), out))
ok = True
for label, vulnerable, oob, p, out in procs:
    p.wait()
    findings = json.load(open(out))["findings"]
    got = {f["rule_id"]: f["confidence"] for f in findings if f["rule_id"] in (RULE, DATAFILE)}
    want = ({RULE: "certain"} if vulnerable and oob else {}) | ({DATAFILE: "firm"} if vulnerable else {})
    good = got == want
    ok = ok and good
    print(f"{label}: {got or 'nothing'}" + ("" if good else f"   <-- want {want or 'nothing'}"))
shutil.rmtree(d)
raise SystemExit(0 if ok else 1)
