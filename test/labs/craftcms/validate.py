#!/usr/bin/env python3
"""Scans the lab's four Craft CMS sites (at once) with apps.craftcms and
checks: 4.4.14 reports CVE-2023-41892 (conditions/render built FnStream,
which called phpcredits) and CVE-2025-32432 (the image transform did the
same), 4.4.15 CVE-2025-32432, 5.5.1.1 CVE-2025-32432 and CVE-2024-56145
(?--templatesPath= a missing directory: not found), 5.6.17 nothing. Pass yawast's path as the first
argument, or have it on PATH."""
import json, os, shutil, ssl, subprocess, sys, tempfile, time, urllib.error, urllib.request

WAIT = 300
WATCH = {"app.craftcms.cve-2023-41892", "app.craftcms.cve-2025-32432", "app.craftcms.cve-2024-56145"}
CHECKS = "recon.root,apps.craftcms"
ARGS = []
TARGETS = [  # name, URL, checks, scan arguments, findings expected: (rule, text in the payload or @parameter)
    ("Craft 4.4.14 (CVE-2023-41892, CVE-2025-32432)", "http://127.0.0.1:10726/", CHECKS, ARGS,
     [("app.craftcms.cve-2023-41892", "FnStream"), ("app.craftcms.cve-2025-32432", "FnStream")]),
    ("Craft 4.4.15 (CVE-2025-32432)", "http://127.0.0.1:10727/", CHECKS, ARGS, [("app.craftcms.cve-2025-32432", "FnStream")]),
    ("Craft 5.5.1.1 (CVE-2025-32432, CVE-2024-56145)", "http://127.0.0.1:10822/", CHECKS, ARGS,
     [("app.craftcms.cve-2025-32432", "FnStream"), ("app.craftcms.cve-2024-56145", "--templatesPath")]),
    ("Craft 5.6.17", "http://127.0.0.1:10823/", CHECKS, ARGS, []),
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
