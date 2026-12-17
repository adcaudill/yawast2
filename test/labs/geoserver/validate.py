#!/usr/bin/env python3
"""Scans the lab's GeoServers (at once) with apps.geoserver and checks:
2.23.2 reports CVE-2024-36401 (it evaluated java.util.Locale.getDefault()
as a property name); 2.25.2 reports nothing. Pass yawast's path as the
first argument, or have it on PATH."""
import json, os, shutil, subprocess, sys, tempfile, time, urllib.request

RULE = "app.geoserver.cve-2024-36401"
TARGETS = [("2.23.2", "http://127.0.0.1:9941/geoserver/web/", True), ("2.25.2", "http://127.0.0.1:9942/geoserver/web/", False)]

yawast = sys.argv[1] if len(sys.argv) > 1 else shutil.which("yawast")
if not yawast:
    raise SystemExit("yawast not found (pass its path)")


def up(url):
    try:
        with urllib.request.urlopen(url.replace("web/", "wfs?service=WFS&version=2.0.0&request=GetCapabilities"), timeout=10) as r:
            return b"FeatureType" in r.read()
    except OSError:
        return False


for _ in range(120):  # GeoServer takes a minute or two
    if all(up(u) for _, u, _ in TARGETS):
        break
    time.sleep(3)

d = tempfile.mkdtemp()
procs = []
for name, url, vulnerable in TARGETS:
    out = os.path.join(d, name + ".json")
    p = subprocess.Popen([yawast, "scan", url, "--checks", "recon.root,apps.geoserver", "--format", "json", "--output", out],
                         stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    procs.append((name, vulnerable, p, out))
ok = True
for name, vulnerable, p, out in procs:
    p.wait()
    got = sorted({f["rule_id"] for f in json.load(open(out))["findings"] if f["rule_id"] == RULE})
    good = got == ([RULE] if vulnerable else [])
    ok = ok and good
    print(f"{name}: {got or 'nothing'}{'' if good else '   <-- UNEXPECTED'}")
shutil.rmtree(d)
raise SystemExit(0 if ok else 1)
