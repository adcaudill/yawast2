#!/usr/bin/env python3
"""Scans the lab's Cacti servers (at once) with inject.sqli and checks:
CVE-2023-39361 on 1.2.24 (graph_view.php's rfilter, as the guest) is
found (boolean-based, firm: a true condition lists the tree's graph, a
false one doesn't); 1.2.25 nothing. Pass yawast's path as the first
argument, or have it on PATH."""
import json, os, shutil, subprocess, sys, tempfile, time, urllib.request

VIEW = "graph_view.php?action=tree_content&node=1-1-tree_anchor&rfilter=Lab"
TARGETS = [  # name, URL, expected inject.sqli parameters
    ("1.2.24", "http://127.0.0.1:10251/" + VIEW, {"rfilter"}),
    ("1.2.25", "http://127.0.0.1:10252/" + VIEW, set()),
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


for _ in range(90):  # the entrypoint loads the schema first
    if all(up(u) for _, u, _ in TARGETS):
        break
    time.sleep(2)
else:
    raise SystemExit("not every Cacti is up")

d = tempfile.mkdtemp()
procs = []
for name, url, want in TARGETS:
    out = os.path.join(d, "".join(c if c.isalnum() else "_" for c in name) + ".json")
    p = subprocess.Popen([yawast, "scan", url, "--checks", "recon.root,inject.sqli", "--format", "json", "--output", out],
                         stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    procs.append((name, want, p, out))
ok = True
for name, want, p, out in procs:
    p.wait()
    fs = [f for f in json.load(open(out))["findings"] if f["rule_id"] == "inject.sqli"]
    got = {f["location"].get("parameter") for f in fs}
    good = got == want
    ok = ok and good
    print(f"{name}: {sorted(got) or 'nothing'}" + ("" if good else f"   <-- want {sorted(want) or 'nothing'}"))
shutil.rmtree(d)
raise SystemExit(0 if ok else 1)
