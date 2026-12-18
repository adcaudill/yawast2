#!/usr/bin/env python3
"""Scans the lab's GeoServer servers (at once) with apps.geoserver-sqli and
checks: 2.22.1 reports CVE-2023-25157 (the PostGIS layer's database named
the computed text strStartsWith's filter cast), 2.22.2 nothing. Pass
yawast's path as the first argument, or have it on PATH."""
import json, os, shutil, subprocess, sys, tempfile, time, urllib.request

RULE = "app.geoserver.cve-2023-25157"
TARGETS = [("2.22.1", "http://127.0.0.1:10211/geoserver/", True), ("2.22.2", "http://127.0.0.1:10212/geoserver/", False)]

yawast = sys.argv[1] if len(sys.argv) > 1 else shutil.which("yawast")
if not yawast:
    raise SystemExit("yawast not found (pass its path)")


def up(url):
    try:
        q = "ows?service=wfs&version=1.0.0&request=DescribeFeatureType&typeName=lab:example"
        with urllib.request.urlopen(url + q, timeout=10) as r:
            return b'name="example"' in r.read()
    except OSError:
        return False


for _ in range(120):  # up once setup.sh has added the layer
    if all(up(u) for _, u, _ in TARGETS):
        break
    time.sleep(2)
else:
    raise SystemExit("not every GeoServer has its layer")

d = tempfile.mkdtemp()
procs = []
for name, url, vulnerable in TARGETS:
    out = os.path.join(d, "".join(c if c.isalnum() else "_" for c in name) + ".json")
    p = subprocess.Popen([yawast, "scan", url, "--checks", "recon.root,apps.geoserver-sqli", "--format", "json", "--output", out],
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
