#!/usr/bin/env python3
"""Scans the lab's OFBiz servers (at once) with apps.ofbiz-programexport
and checks: 18.12.12, 18.12.13 and 18.12.14 report CVE-2024-38856
(ProgramExport ran Groovy without a login; on the first two it also stands
for CVE-2024-32113 and CVE-2024-36104, the same view reached through
forgotPassword), 18.12.15 nothing. Pass yawast's path as the first
argument, or have it on PATH."""
import json, os, shutil, ssl, subprocess, sys, tempfile, time, urllib.request

RULE = "app.ofbiz.cve-2024-38856"
TARGETS = [
    ("18.12.12", "https://127.0.0.1:9263/", True),
    ("18.12.13", "https://127.0.0.1:9264/", True),
    ("18.12.14", "https://127.0.0.1:9261/", True),
    ("18.12.15", "https://127.0.0.1:9262/", False),
]

yawast = sys.argv[1] if len(sys.argv) > 1 else shutil.which("yawast")
if not yawast:
    raise SystemExit("yawast not found (pass its path)")


CTX = ssl._create_unverified_context()


def up(url):
    try:
        with urllib.request.urlopen(url + "webtools/control/main", timeout=10, context=CTX) as r:
            return r.status == 200
    except OSError:
        return False


for _ in range(150):  # OFBiz takes a few minutes to start
    if all(up(u) for _, u, _ in TARGETS):
        break
    time.sleep(2)

d = tempfile.mkdtemp()
procs = []
for name, url, vulnerable in TARGETS:
    out = os.path.join(d, "".join(c if c.isalnum() else "_" for c in name) + ".json")
    p = subprocess.Popen([yawast, "scan", url, "--checks", "recon.root,apps.ofbiz-programexport", "--format", "json", "--output", out],
                         stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    procs.append((name, vulnerable, p, out))
ok = True
for name, vulnerable, p, out in procs:
    p.wait()
    rep = json.load(open(out))
    got = sorted({f["rule_id"] for f in rep["findings"] if f["rule_id"] == RULE})
    good = got == ([RULE] if vulnerable else []) and not any(
        c["id"] == "recon.root" and c["status"] == "error" for c in rep["checks"])
    ok = ok and good
    print(f"{name}: {got or 'nothing'}{'' if good else '   <-- UNEXPECTED'}")
shutil.rmtree(d)
raise SystemExit(0 if ok else 1)
