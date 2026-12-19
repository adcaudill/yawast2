#!/usr/bin/env python3
"""Scans the lab's Jupyter Notebook servers (at once) with inject.redirect
and checks: CVE-2020-26215 on 6.1.4 (//<host>/ redirected to //<host>) is
found, certain; 6.1.5 nothing. Pass yawast's path as the first argument,
or have it on PATH."""
import json, os, shutil, subprocess, sys, tempfile, time, urllib.request

TARGETS = [  # name, URL, expected inject.redirect.open parameters
    ("6.1.4", "http://127.0.0.1:10331/tree", {"path"}),
    ("6.1.5", "http://127.0.0.1:10332/tree", set()),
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


for _ in range(90):  # Jupyter starts
    if all(up(u) for _, u, _ in TARGETS):
        break
    time.sleep(2)
else:
    raise SystemExit("not every server is up")

d = tempfile.mkdtemp()
procs = []
for name, url, want in TARGETS:
    out = os.path.join(d, "".join(c if c.isalnum() else "_" for c in name) + ".json")
    p = subprocess.Popen([yawast, "scan", url, "--checks", "recon.root,inject.redirect", "--format", "json", "--output", out],
                         stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    procs.append((name, want, p, out))
ok = True
for name, want, p, out in procs:
    p.wait()
    fs = [f for f in json.load(open(out))["findings"] if f["rule_id"] == "inject.redirect.open"]
    got = {f["location"].get("parameter") for f in fs}
    good = got == want and all(f["confidence"] == "certain" for f in fs)
    ok = ok and good
    print(f"{name}: {sorted(got) or 'nothing'}" + ("" if good else f"   <-- want {sorted(want) or 'nothing'}"))
shutil.rmtree(d)
raise SystemExit(0 if ok else 1)
