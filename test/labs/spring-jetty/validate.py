#!/usr/bin/env python3
"""Scans the lab's Spring Boot apps on Jetty (at once) with
apps.spring-jetty-traversal and checks: Spring Framework 6.1.5 reports
CVE-2025-41242 (/etc/passwd through UTF-8 segments Spring's decoder
truncates), 6.2.10 nothing.
http.static-traversal finds 6.1.5 too, with the same segments.
Pass yawast's path as the first argument, or have it on PATH."""
import json, os, shutil, subprocess, sys, tempfile, time, urllib.request

RULE = "app.spring.cve-2025-41242"
# The generic check finds it too.
GENERIC = "http.static-traversal"
TARGETS = [("Spring 6.1.5", "http://127.0.0.1:10071/", True), ("Spring 6.2.10", "http://127.0.0.1:10072/", False)]

yawast = sys.argv[1] if len(sys.argv) > 1 else shutil.which("yawast")
if not yawast:
    raise SystemExit("yawast not found (pass its path)")


def up(url):
    try:
        with urllib.request.urlopen(url, timeout=10) as r:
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
    p = subprocess.Popen([yawast, "scan", url, "--checks", "recon.root,apps.spring-jetty-traversal,discovery.crawl,http.static-traversal", "--format", "json", "--output", out],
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
