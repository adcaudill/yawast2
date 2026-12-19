#!/usr/bin/env python3
"""Scans the lab's Elasticsearch nodes (at once) with
apps.elasticsearch-plugin and checks: 1.4.4 reports CVE-2015-3337
(/etc/passwd through ../ from the head site plugin), 1.6.0 nothing (its
version rules the probe out).
http.static-traversal finds 1.4.4 too, from /_plugin/head/ (the product
catalog's).
Pass yawast's path as the first argument, or have it on PATH."""
import json, os, shutil, subprocess, sys, tempfile, time, urllib.request

RULE = "app.elasticsearch.cve-2015-3337"
# The generic check finds it too (from the directory the catalog names).
GENERIC = "http.static-traversal"
TARGETS = [("1.4.4, head", "http://127.0.0.1:10061/", True), ("1.6.0, head", "http://127.0.0.1:10062/", False)]

yawast = sys.argv[1] if len(sys.argv) > 1 else shutil.which("yawast")
if not yawast:
    raise SystemExit("yawast not found (pass its path)")


def up(url):
    try:
        with urllib.request.urlopen(url, timeout=10) as r:
            return r.status == 200
    except OSError:
        return False


for _ in range(60):
    if all(up(u) for _, u, _ in TARGETS):
        break
    time.sleep(2)

d = tempfile.mkdtemp()
procs = []
for name, url, vulnerable in TARGETS:
    out = os.path.join(d, "".join(c if c.isalnum() else "_" for c in name) + ".json")
    p = subprocess.Popen([yawast, "scan", url, "--checks", "recon.root,apps.elasticsearch-plugin,discovery.crawl,discovery.product-endpoints,http.static-traversal", "--format", "json", "--output", out],
                         stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    procs.append((name, vulnerable, p, out))
ok = True
for name, vulnerable, p, out in procs:
    p.wait()
    got = sorted({f["rule_id"] for f in json.load(open(out))["findings"] if f["rule_id"] in (RULE, GENERIC)})
    good = got == (sorted([RULE, GENERIC]) if vulnerable else [])
    ok = ok and good
    print(f"{name}: {got or 'nothing'}{'' if good else '   <-- UNEXPECTED'}")
shutil.rmtree(d)
raise SystemExit(0 if ok else 1)
