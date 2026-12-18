#!/usr/bin/env python3
"""Scans the lab's Jetty servers (at once) with apps.jetty-webinf and
checks: 9.4.37 reports CVE-2021-28164 and CVE-2021-34429, 9.4.40
CVE-2021-34429 only, 9.4.43 nothing, whether its version rules the check
out (selected by pattern) or it runs (named exactly). Pass yawast's path as
the first argument, or have it on PATH."""
import json, os, shutil, subprocess, sys, tempfile, time, urllib.request

A, B = "app.jetty.cve-2021-28164", "app.jetty.cve-2021-34429"
SCANS = [("9.4.37", "http://127.0.0.1:9721/", "apps.jetty*", {A, B}),
         ("9.4.40", "http://127.0.0.1:9722/", "apps.jetty*", {B}),
         ("9.4.43", "http://127.0.0.1:9723/", "apps.jetty*", set()),
         ("9.4.43, check named", "http://127.0.0.1:9723/", "apps.jetty-webinf", set())]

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
    if all(up(u) for _, u, _, _ in SCANS):
        break
    time.sleep(2)

d = tempfile.mkdtemp()
procs = []
for name, url, check, want in SCANS:
    out = os.path.join(d, "".join(c if c.isalnum() else "_" for c in name) + ".json")
    p = subprocess.Popen([yawast, "scan", url, "--checks", "recon.root," + check, "--format", "json", "--output", out],
                         stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    procs.append((name, want, p, out))
ok = True
for name, want, p, out in procs:
    p.wait()
    got = {f["rule_id"] for f in json.load(open(out))["findings"] if f["rule_id"].startswith("app.jetty")}
    good = got == want
    ok = ok and good
    print(f"{name}: {sorted(got) or 'nothing'}{'' if good else f'   <-- want {sorted(want) or 'nothing'}'}")
shutil.rmtree(d)
raise SystemExit(0 if ok else 1)
