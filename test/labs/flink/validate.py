#!/usr/bin/env python3
"""Scans the lab's Flink job managers (at once) with apps.flink and checks:
1.11.2 reports CVE-2020-17519 (/etc/passwd through the log handler),
1.11.3 nothing (its version rules the probe out).
http.static-traversal finds 1.11.2 too, from /jobmanager/logs/ (the product
catalog's).
Pass yawast's path as the first argument, or have it on PATH."""
import json, os, shutil, subprocess, sys, tempfile, time, urllib.request

RULE = "app.flink.cve-2020-17519"
UPLOAD = "app.flink.cve-2020-17518"  # at --level intrusive: a marker uploaded to /tmp
# The generic check finds it too (from the directory the catalog names).
GENERIC = "http.static-traversal"
TARGETS = [("1.11.2", "http://127.0.0.1:9371/", True), ("1.11.3", "http://127.0.0.1:9372/", False)]

yawast = sys.argv[1] if len(sys.argv) > 1 else shutil.which("yawast")
if not yawast:
    raise SystemExit("yawast not found (pass its path)")


def up(url):
    try:
        with urllib.request.urlopen(url + "config", timeout=10) as r:
            return r.status == 200
    except OSError:
        return False


for _ in range(90):
    if all(up(u) for _, u, _ in TARGETS):
        break
    time.sleep(2)

d = tempfile.mkdtemp()
procs = []
for name, url, vulnerable in TARGETS:
    out = os.path.join(d, "".join(c if c.isalnum() else "_" for c in name) + ".json")
    p = subprocess.Popen([yawast, "scan", url, "--checks", "recon.root,apps.flink,discovery.crawl,discovery.product-endpoints,http.static-traversal", "--level", "intrusive", "--format", "json", "--output", out],
                         stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    procs.append((name, vulnerable, p, out))
ok = True
for name, vulnerable, p, out in procs:
    p.wait()
    got = sorted({f["rule_id"] for f in json.load(open(out))["findings"] if f["rule_id"] in (RULE, GENERIC, UPLOAD)})
    good = got == (sorted([RULE, GENERIC, UPLOAD]) if vulnerable else [])
    ok = ok and good
    print(f"{name}: {got or 'nothing'}{'' if good else '   <-- UNEXPECTED'}")
shutil.rmtree(d)
raise SystemExit(0 if ok else 1)
