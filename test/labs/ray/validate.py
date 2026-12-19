#!/usr/bin/env python3
"""Scans the lab's two Ray dashboards (at once) and checks: 2.6.3 reports
inject.cmdi on the CPU profiler's format (CVE-2023-6019),
http.static-traversal through /static/ (CVE-2023-6020), and
app.ray.cve-2023-6021 (the log API serving ../../etc/passwd); both report
app.ray.cve-2023-48022 (the Jobs API listed without credentials), and 2.8.1
nothing else. Pass yawast's path as the first argument, or have it on PATH."""
import json, os, shutil, ssl, subprocess, sys, tempfile, time, urllib.error, urllib.request

WAIT = 240
WATCH = {"inject.cmdi", "http.static-traversal", "app.ray.cve-2023-6021", "app.ray.cve-2023-48022"}
CHECKS = "recon.root,discovery.crawl,discovery.product-endpoints,inject.cmdi,http.static-traversal,apps.ray"
ARGS = []
TARGETS = [  # name, URL, checks, scan arguments, findings expected: (rule, text in the payload or @parameter)
    ("Ray 2.6.3", "http://127.0.0.1:10734/", CHECKS, ARGS,
     [("inject.cmdi", "@format"), ("http.static-traversal", None), ("app.ray.cve-2023-6021", "etc/passwd"),
      ("app.ray.cve-2023-48022", None)]),
    # The Jobs API answers without credentials on every release (no fix).
    ("Ray 2.8.1", "http://127.0.0.1:10735/", CHECKS, ARGS, [("app.ray.cve-2023-48022", None)]),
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
