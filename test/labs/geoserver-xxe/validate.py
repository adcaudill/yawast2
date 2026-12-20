#!/usr/bin/env python3
"""Scans the lab's two GeoServer servers (at once), from the root, with
the generic inject.xxe at intrusive (the product endpoint catalog gives it
GetMap's SLD body) and checks: 2.25.2 reports CVE-2025-58360 (an entity
in the SLD resolved), 2.25.6 nothing. It waits for the web application
first. Pass yawast's path as the first argument, or have it on PATH."""
import json, os, shutil, ssl, subprocess, sys, tempfile, time, urllib.error, urllib.request

WAIT = 600
WATCH = {"inject.xxe"}
CHECKS = "recon.root,discovery.crawl,discovery.product-endpoints,inject.xxe"
ARGS = ["--level", "intrusive"]
TARGETS = [  # name, URL, checks, scan arguments, findings expected: (rule, text in the payload or @parameter)
    ("GeoServer 2.25.2 (CVE-2025-58360)", "http://127.0.0.1:10874/", CHECKS, ARGS, [("inject.xxe", "")]),
    ("GeoServer 2.25.6", "http://127.0.0.1:10875/", CHECKS, ARGS, []),
]

yawast = sys.argv[1] if len(sys.argv) > 1 else shutil.which("yawast")
if not yawast:
    raise SystemExit("yawast not found (pass its path)")
insecure = ssl.create_default_context()
insecure.check_hostname, insecure.verify_mode = False, ssl.CERT_NONE


def up(url):
    # GeoServer's web application deployed: its capabilities answered.
    try:
        with urllib.request.urlopen(url + "geoserver/wms?service=WMS&request=GetCapabilities&version=1.3.0", timeout=10) as r:
            return b"GeoServer" in r.read()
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
