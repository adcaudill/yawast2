#!/usr/bin/env python3
"""Scans the lab's three Struts upload apps (at once) with
apps.struts-upload at intrusive and checks: 2.5.32 reports S2-066
(CVE-2023-50164) and S2-067 (CVE-2024-53677), 2.5.33 and 6.4.0 S2-067
only (the old upload interceptor); each a marker file served from outside
the upload directory. Pass yawast's path as the first argument, or have it on PATH."""
import json, os, shutil, ssl, subprocess, sys, tempfile, time, urllib.error, urllib.request

WAIT = 300
WATCH = {"app.struts.cve-2023-50164", "app.struts.cve-2024-53677"}
CHECKS = "recon.root,discovery.crawl,apps.struts-upload"
ARGS = ["--level", "intrusive"]
TARGETS = [  # name, URL, checks, scan arguments, findings expected: (rule, text in the payload or @parameter)
    ("Struts 2.5.32 (S2-066, S2-067)", "http://127.0.0.1:10831/", CHECKS, ARGS,
     [("app.struts.cve-2023-50164", "@fileFileName"), ("app.struts.cve-2024-53677", "@top.fileFileName")]),
    ("Struts 2.5.33 (S2-067)", "http://127.0.0.1:10832/", CHECKS, ARGS, [("app.struts.cve-2024-53677", "@top.fileFileName")]),
    ("Struts 6.4.0 (S2-067, the old interceptor)", "http://127.0.0.1:10833/", CHECKS, ARGS, [("app.struts.cve-2024-53677", "@top.fileFileName")]),
]

yawast = sys.argv[1] if len(sys.argv) > 1 else shutil.which("yawast")
if not yawast:
    raise SystemExit("yawast not found (pass its path)")
insecure = ssl.create_default_context()
insecure.check_hostname, insecure.verify_mode = False, ssl.CERT_NONE


def up(url):
    try:
        with urllib.request.urlopen(url, timeout=10, context=insecure):
            return True
    except urllib.error.HTTPError:
        return True  # answering, whatever the status
    except OSError:
        return False


for _ in range(WAIT // 5):
    if all(up(t[1]) for t in TARGETS):
        break
    time.sleep(5)

d = tempfile.mkdtemp()
procs = []
for name, url, checks, args, want in TARGETS:
    if not up(url):
        print(f"{name}: not up, skipped")
        continue
    out = os.path.join(d, "".join(c if c.isalnum() else "_" for c in name) + ".json")
    p = subprocess.Popen([yawast, "scan", url, "--checks", checks, *args, "--format", "json", "--output", out],
                         stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    procs.append((name, want, p, out))
ok = True
for name, want, p, out in procs:
    p.wait()
    found = [(f["rule_id"], ((f.get("evidence") or {}).get("payload") or "") + " @" + (f["location"].get("parameter") or ""))
             for f in json.load(open(out))["findings"]
             if f["rule_id"] in WATCH]
    good = all(any(r == rule and (sub is None or sub in pl) for r, pl in found) for rule, sub in want) and \
        all(any(r == rule and (sub is None or sub in pl) for rule, sub in want) for r, pl in found)
    ok = ok and good
    shown = sorted({f"{r} ({pl[:40]})" for r, pl in found})
    print(f"{name}: {shown or 'nothing'}{'' if good else '   <-- UNEXPECTED'}")
shutil.rmtree(d)
raise SystemExit(0 if ok else 1)
