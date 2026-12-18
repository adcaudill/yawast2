#!/usr/bin/env python3
"""Scans the lab's gateways (at once) with apps.spring-cloud-gateway at
--level dangerous and checks: 3.1.0 reports CVE-2022-22947 (an added
route's SpEL computed a product), 3.1.1 nothing; and that each gateway's
routes are back to the one it started with. Pass yawast's path as the
first argument, or have it on PATH."""
import json, os, shutil, subprocess, sys, tempfile, time, urllib.request

RULE = "app.spring-cloud-gateway.cve-2022-22947"
TARGETS = [("3.1.0", "http://127.0.0.1:9701/", True), ("3.1.1", "http://127.0.0.1:9702/", False)]

yawast = sys.argv[1] if len(sys.argv) > 1 else shutil.which("yawast")
if not yawast:
    raise SystemExit("yawast not found (pass its path)")


def routes(url):
    with urllib.request.urlopen(url + "actuator/gateway/routes", timeout=10) as r:
        return sorted(x["route_id"] for x in json.load(r))


for _ in range(90):
    try:
        for _, u, _ in TARGETS:
            routes(u)
        break
    except (OSError, ValueError):
        time.sleep(2)

d = tempfile.mkdtemp()
procs = []
for name, url, vulnerable in TARGETS:
    out = os.path.join(d, name + ".json")
    p = subprocess.Popen([yawast, "scan", url, "--level", "dangerous", "--checks", "recon.root,apps.spring-cloud-gateway",
                          "--format", "json", "--output", out], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    procs.append((name, url, vulnerable, p, out))
ok = True
for name, url, vulnerable, p, out in procs:
    p.wait()
    got = sorted({f["rule_id"] for f in json.load(open(out))["findings"] if f["rule_id"] == RULE})
    left = routes(url)
    good = got == ([RULE] if vulnerable else []) and left == ["index"]
    ok = ok and good
    print(f"{name}: {got or 'nothing'}; routes after: {left}{'' if good else '   <-- UNEXPECTED'}")
shutil.rmtree(d)
raise SystemExit(0 if ok else 1)
