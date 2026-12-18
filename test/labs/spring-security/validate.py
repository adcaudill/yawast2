#!/usr/bin/env python3
"""Scans the lab's Spring Security apps (at once) with the crawler and
http.forbidden-bypass and checks: on 5.6.3, /admin/index (refused) is
served with an encoded line feed (CVE-2022-22978); on 5.6.4, nothing.
Pass yawast's path as the first argument, or have it on PATH."""
import json, os, shutil, subprocess, sys, tempfile, time, urllib.request

RULE = "http.forbidden.bypass"
TARGETS = [("Spring Security 5.6.3", "http://127.0.0.1:9311/", True), ("Spring Security 5.6.4", "http://127.0.0.1:9312/", False)]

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
    p = subprocess.Popen([yawast, "scan", url, "--checks", "recon.*,discovery.crawl*,http.forbidden-bypass", "--format", "json", "--output", out],
                         stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    procs.append((name, vulnerable, p, out))
ok = True
for name, vulnerable, p, out in procs:
    p.wait()
    got = sorted({f["rule_id"] for f in json.load(open(out))["findings"]
                  if f["rule_id"] == RULE and f["location"]["url"].endswith("/admin/index")
                  and f["evidence"]["data"].get("technique") in ("encoded line feed", "encoded carriage return")})
    good = got == ([RULE] if vulnerable else [])
    ok = ok and good
    print(f"{name}: {got or 'nothing'}{'' if good else '   <-- UNEXPECTED'}")
shutil.rmtree(d)
raise SystemExit(0 if ok else 1)
