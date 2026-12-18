#!/usr/bin/env python3
"""Scans the lab's Struts forms (at once, at --level intrusive, where forms
are posted) with inject.ssti and checks inject.el, certain, on S2-001's
username and password (a failed login redisplays them evaluated as
%{...}) and S2-053's redirectUri. Pass yawast's path as the first argument,
or have it on PATH."""
import json, os, shutil, subprocess, sys, tempfile, time, urllib.request

TARGETS = [  # name, URL, expected inject.el parameters
    ("S2-001", "http://127.0.0.1:10261/", {"username", "password"}),
    ("S2-053", "http://127.0.0.1:10262/hello.action", {"redirectUri"}),
]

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
    if all(up(u) for _, u, _ in TARGETS):
        break
    time.sleep(2)
else:
    raise SystemExit("not every app is up")

d = tempfile.mkdtemp()
procs = []
for name, url, want in TARGETS:
    out = os.path.join(d, name + ".json")
    args = [yawast, "scan", url, "--level", "intrusive", "--checks", "recon.root,discovery.crawl,inject.ssti",
            "--format", "json", "--output", out]
    procs.append((name, want, subprocess.Popen(args, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL), out))
ok = True
for name, want, p, out in procs:
    p.wait()
    fs = [f for f in json.load(open(out))["findings"] if f["rule_id"] == "inject.el"]
    got = {f["location"].get("parameter") for f in fs}
    good = got == want and all(f["confidence"] == "certain" for f in fs)
    ok = ok and good
    print(f"{name}: {sorted(got) or 'nothing'}" + ("" if good else f"   <-- want {sorted(want)}, certain"))
shutil.rmtree(d)
raise SystemExit(0 if ok else 1)
