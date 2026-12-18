#!/usr/bin/env python3
"""Scans the lab's Zabbix front ends (at once) with inject.sqli and checks:
CVE-2016-10134 on 3.0.3 (jsrpc.php's profileIdx2, without a login) is
found, certain (MySQL computed a marker and product into its XPATH error);
3.0.4 nothing, though it shows SQL errors too. Pass yawast's path as the
first argument, or have it on PATH."""
import json, os, shutil, subprocess, sys, tempfile, time, urllib.request

RPC = "jsrpc.php?type=0&mode=1&method=screen.get&profileIdx=web.item.graph&resourcetype=17&profileIdx2=1"
TARGETS = [  # name, URL, expected inject.sqli parameters
    ("3.0.3", "http://127.0.0.1:10241/" + RPC, {"profileIdx2"}),
    ("3.0.4", "http://127.0.0.1:10242/" + RPC, set()),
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


for _ in range(90):  # MySQL loads the schema first
    if all(up(u) for _, u, _ in TARGETS):
        break
    time.sleep(2)
else:
    raise SystemExit("not every front end is up")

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
    good = got == want and all(f["confidence"] == "certain" for f in fs)
    ok = ok and good
    print(f"{name}: {sorted(got) or 'nothing'}" + ("" if good else f"   <-- want {sorted(want) or 'nothing'}"))
shutil.rmtree(d)
raise SystemExit(0 if ok else 1)
