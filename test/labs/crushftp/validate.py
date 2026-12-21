#!/usr/bin/env python3
"""Scans the lab's CrushFTP servers with apps.crushftp at safe and at
intrusive, and checks: 11.3.0 reports CVE-2025-31161 (firm from its web
build's date at safe; certain at intrusive: the AWS4 header made a random
cookie crushadmin's session, then signed out) and CVE-2025-54309 (firm,
from the date); 11.3.3 CVE-2025-54309 only; 11.5.5 nothing. Pass yawast's
path as the first argument, or have it on PATH."""
import json, os, shutil, subprocess, sys, tempfile, time, urllib.request

AWS4, AS2 = "app.crushftp.cve-2025-31161", "app.crushftp.cve-2025-54309"
TARGETS = [  # name, URL, findings at safe, at intrusive
    ("11.3.0", "http://127.0.0.1:10972/", {AWS4: "firm", AS2: "firm"}, {AWS4: "certain", AS2: "firm"}),
    ("11.3.3", "http://127.0.0.1:10973/", {AS2: "firm"}, {AS2: "firm"}),
    ("11.5.5", "http://127.0.0.1:10974/", {}, {}),
]

yawast = sys.argv[1] if len(sys.argv) > 1 else shutil.which("yawast")
if not yawast:
    raise SystemExit("yawast not found (pass its path)")


def up(url):
    try:
        with urllib.request.urlopen(url + "WebInterface/login.html", timeout=10) as r:
            return r.status == 200
    except OSError:
        return False


for _ in range(60):
    if all(up(u) for _, u, _, _ in TARGETS):
        break
    time.sleep(5)

d = tempfile.mkdtemp()
ok = True
for name, url, safe, intrusive in TARGETS:
    for level, want in (("safe", safe), ("intrusive", intrusive)):
        out = os.path.join(d, f"{name}-{level}.json")
        subprocess.run([yawast, "scan", url, "--checks", "recon.root,apps.crushftp", "--level", level, "--format", "json",
                        "--output", out], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        fs = [f for f in json.load(open(out))["findings"] if f["rule_id"].startswith("app.crushftp.")]
        got = {f["rule_id"]: f["confidence"] for f in fs}
        good = got == want and all(f["evidence"].get("data", {}).get("signed_out") == "yes"
                                   for f in fs if f["confidence"] == "certain")
        ok = ok and good
        print(f"{name}, {level}: {dict(sorted(got.items())) or 'nothing'}{'' if good else '   <-- UNEXPECTED'}")
shutil.rmtree(d)
raise SystemExit(0 if ok else 1)
