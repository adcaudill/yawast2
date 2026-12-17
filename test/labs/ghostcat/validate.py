#!/usr/bin/env python3
"""Scans the lab's Tomcats with apps.tomcat.ghostcat (selected by pattern,
so the version can rule it out) and checks: 9.0.30 reports CVE-2020-1938
(AJP on 8009 included /WEB-INF/web.xml); 9.0.97 is ruled out by its
version. Both are on 127.0.0.1, whose 8009 is 9.0.30's AJP: 9.0.97's
AJP is off, as it ships. Pass yawast's path as the first argument, or
have it on PATH."""
import json, os, shutil, subprocess, sys, tempfile, time, urllib.request

RULE = "app.tomcat.cve-2020-1938"
TARGETS = [("9.0.30", "http://127.0.0.1:9871/", True), ("9.0.97", "http://127.0.0.1:9872/", False)]

yawast = sys.argv[1] if len(sys.argv) > 1 else shutil.which("yawast")
if not yawast:
    raise SystemExit("yawast not found (pass its path)")


def up(url):
    try:
        with urllib.request.urlopen(url, timeout=10) as r:
            return True
    except urllib.error.HTTPError:
        return True
    except OSError:
        return False


for _ in range(60):
    if all(up(u) for _, u, _ in TARGETS):
        break
    time.sleep(2)

d = tempfile.mkdtemp()
procs = []
for name, url, vulnerable in TARGETS:
    out = os.path.join(d, name + ".json")
    p = subprocess.Popen([yawast, "scan", url, "--checks", "recon.root,discovery.crawl,apps.tomcat.gh*", "--format", "json", "--output", out],
                         stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    procs.append((name, vulnerable, p, out))
ok = True
for name, vulnerable, p, out in procs:
    p.wait()
    rep = json.load(open(out))
    got = sorted({f["rule_id"] for f in rep["findings"] if f["rule_id"] == RULE})
    status = [c for c in rep["checks"] if c["id"] == "apps.tomcat.ghostcat"]
    good = got == ([RULE] if vulnerable else [])
    if not vulnerable:
        good = good and bool(status) and "not applicable" in status[0].get("reason", "")
    ok = ok and good
    print(f"{name}: {got or 'nothing'} {status[0].get('reason', '')[:80] if status else ''}{'' if good else '   <-- UNEXPECTED'}")
shutil.rmtree(d)
raise SystemExit(0 if ok else 1)
