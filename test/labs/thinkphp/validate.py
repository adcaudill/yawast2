#!/usr/bin/env python3
"""Scans the lab's ThinkPHP servers (at once) with apps.thinkphp and checks:
5.0.20 reports the invokefunction RCE (CVE-2018-20062), 5.0.23 the _method
override, 6.0.12 nothing. Pass yawast's path as the first argument, or have
it on PATH."""
import json, os, shutil, subprocess, sys, tempfile, time, urllib.request

TARGETS = [("5.0.20", "http://127.0.0.1:9901/", {"app.thinkphp.cve-2018-20062"}),
           ("5.0.23", "http://127.0.0.1:9902/", {"app.thinkphp.method-override-rce"}),
           ("6.0.12", "http://127.0.0.1:9903/", set())]

yawast = sys.argv[1] if len(sys.argv) > 1 else shutil.which("yawast")
if not yawast:
    raise SystemExit("yawast not found (pass its path)")


def up(url):
    try:
        with urllib.request.urlopen(url, timeout=10) as r:
            return r.status == 200
    except OSError:
        return False


for _ in range(30):
    if all(up(u) for _, u, _ in TARGETS):
        break
    time.sleep(2)

d = tempfile.mkdtemp()
procs = []
for name, url, want in TARGETS:
    out = os.path.join(d, name + ".json")
    p = subprocess.Popen([yawast, "scan", url, "--checks", "recon.root,apps.thinkphp", "--format", "json", "--output", out],
                         stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    procs.append((name, want, p, out))
ok = True
for name, want, p, out in procs:
    p.wait()
    got = {f["rule_id"] for f in json.load(open(out))["findings"] if f["rule_id"].startswith("app.thinkphp")}
    good = got == want
    ok = ok and good
    print(f"{name}: {sorted(got) or 'nothing'}{'' if good else f'   <-- want {sorted(want) or 'nothing'}'}")
shutil.rmtree(d)
raise SystemExit(0 if ok else 1)
