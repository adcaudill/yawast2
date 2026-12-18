#!/usr/bin/env python3
"""Scans the lab's Grafanas with apps.grafana-traversal and checks: 8.2.6
reports CVE-2021-43798 (conf/defaults.ini through a bundled plugin); 8.5.4
nothing, ruled out by its version (selected by pattern) and run anyway
(named exactly).
http.static-traversal finds 8.2.6 too, from a bundled plugin's directory
(the product catalog's).
Pass yawast's path as the first argument, or have it on PATH."""
import json, os, shutil, subprocess, sys, tempfile, time, urllib.request

RULE = "app.grafana.cve-2021-43798"
# The generic check finds it too, from the plugin directory the catalog names.
GENERIC = "http.static-traversal"
SCANS = [("8.2.6", "http://127.0.0.1:9911/", "apps.grafana*", True),
         ("8.5.4", "http://127.0.0.1:9912/", "apps.grafana*", False),
         ("8.5.4, check named", "http://127.0.0.1:9912/", "apps.grafana-traversal", False)]

yawast = sys.argv[1] if len(sys.argv) > 1 else shutil.which("yawast")
if not yawast:
    raise SystemExit("yawast not found (pass its path)")


def up(url):
    try:
        with urllib.request.urlopen(url + "login", timeout=10) as r:
            return r.status == 200
    except OSError:
        return False


for _ in range(60):
    if all(up(u) for _, u, _, _ in SCANS):
        break
    time.sleep(2)

d = tempfile.mkdtemp()
procs = []
for name, url, check, vulnerable in SCANS:
    out = os.path.join(d, "".join(c if c.isalnum() else "_" for c in name) + ".json")
    p = subprocess.Popen([yawast, "scan", url, "--checks", "recon.root,discovery.crawl,discovery.product-endpoints,http.static-traversal," + check, "--format", "json", "--output", out],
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
