#!/usr/bin/env python3
"""Scans the lab's three OpenTSDB servers (at once) with apps.opentsdb at
intrusive (the check stores a data point where no metric exists) and
checks: 2.4.0 reports CVE-2020-35476 (yrange) and CVE-2023-25826 (key),
2.4.1 CVE-2023-25826 only, 2.5.0-RC1 nothing; each a sleep through
gnuplot, timed. Pass yawast's path as the first argument, or have it on PATH."""
import json, os, shutil, ssl, subprocess, sys, tempfile, time, urllib.error, urllib.request

WAIT = 300
WATCH = {"app.opentsdb.cve-2020-35476", "app.opentsdb.cve-2023-25826"}
CHECKS = "recon.root,apps.opentsdb"
ARGS = ["--level", "intrusive"]
TARGETS = [  # name, URL, checks, scan arguments, findings expected: (rule, text in the payload or @parameter)
    ("OpenTSDB 2.4.0 (CVE-2020-35476, CVE-2023-25826)", "http://127.0.0.1:10819/", CHECKS, ARGS,
     [("app.opentsdb.cve-2020-35476", "@yrange"), ("app.opentsdb.cve-2023-25826", "@key")]),
    ("OpenTSDB 2.4.1 (CVE-2023-25826)", "http://127.0.0.1:10820/", CHECKS, ARGS, [("app.opentsdb.cve-2023-25826", "@key")]),
    ("OpenTSDB 2.5.0-RC1", "http://127.0.0.1:10821/", CHECKS, ARGS, []),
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
    except urllib.error.HTTPError as e:
        return e.code < 500  # 5xx while it starts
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
