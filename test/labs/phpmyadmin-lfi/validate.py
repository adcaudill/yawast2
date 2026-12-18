#!/usr/bin/env python3
"""Scans the lab's phpMyAdmin servers (at once) with inject.path-traversal
and checks: CVE-2018-12613 on 4.8.1 (index.php?target=, the allowed page
kept and ?/../.. after it) is found, certain; 4.8.2 nothing. Pass yawast's
path as the first argument, or have it on PATH."""
import json, os, shutil, subprocess, sys, tempfile, time, urllib.request

PAGE = "index.php?target=db_sql.php"
TARGETS = [  # name, URL, expected inject.path-traversal parameters
    ("4.8.1", "http://127.0.0.1:10281/" + PAGE, {"target"}),
    ("4.8.2", "http://127.0.0.1:10282/" + PAGE, set()),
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


for _ in range(90):  # phpMyAdmin needs its MySQL
    if all(up(u) for _, u, _ in TARGETS):
        break
    time.sleep(2)
else:
    raise SystemExit("not every phpMyAdmin is up")

d = tempfile.mkdtemp()
procs = []
for name, url, want in TARGETS:
    out = os.path.join(d, "".join(c if c.isalnum() else "_" for c in name) + ".json")
    p = subprocess.Popen([yawast, "scan", url, "--checks", "recon.root,inject.path-traversal", "--format", "json", "--output", out],
                         stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    procs.append((name, want, p, out))
ok = True
for name, want, p, out in procs:
    p.wait()
    fs = [f for f in json.load(open(out))["findings"] if f["rule_id"] == "inject.path-traversal"]
    got = {f["location"].get("parameter") for f in fs}
    good = got == want and all(f["confidence"] == "certain" for f in fs)
    ok = ok and good
    print(f"{name}: {sorted(got) or 'nothing'}" + ("" if good else f"   <-- want {sorted(want) or 'nothing'}"))
shutil.rmtree(d)
raise SystemExit(0 if ok else 1)
