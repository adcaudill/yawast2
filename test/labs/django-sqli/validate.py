#!/usr/bin/env python3
"""Scans the lab's Django apps (at once) with inject.sqli and checks:
CVE-2022-34265 on 4.0.5 (Trunc()'s kind, in ?date=) and CVE-2020-7471 on
3.0.2 (StringAgg's delimiter, in ?sep=) are found, certain; 4.0.6 and
3.0.3 nothing. CVE-2021-35042 (3.2.4, ?order=) isn't found, and isn't
expected to be (README.md): both order_by apps report nothing. Pass
yawast's path as the first argument, or have it on PATH."""
import json, os, shutil, subprocess, sys, tempfile, time, urllib.request

TARGETS = [  # name, URL, expected inject.sqli parameters
    ("Trunc, 4.0.5", "http://127.0.0.1:10231/?date=minute", {"date"}),
    ("Trunc, 4.0.6", "http://127.0.0.1:10232/?date=minute", set()),
    ("order_by, 3.2.4", "http://127.0.0.1:10233/vuln/?order=-id", set()),
    ("order_by, 3.2.5", "http://127.0.0.1:10234/vuln/?order=-id", set()),
    ("StringAgg, 3.0.2", "http://127.0.0.1:10235/?sep=,", {"sep"}),
    ("StringAgg, 3.0.3", "http://127.0.0.1:10236/?sep=,", set()),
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


for _ in range(90):  # each migrates its database first
    if all(up(u) for _, u, _ in TARGETS):
        break
    time.sleep(2)
else:
    raise SystemExit("not every app is up")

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
    got = {f["location"].get("parameter") for f in json.load(open(out))["findings"] if f["rule_id"] == "inject.sqli"}
    good = got == want
    ok = ok and good
    print(f"{name}: {sorted(got) or 'nothing'}" + ("" if good else f"   <-- want {sorted(want) or 'nothing'}"))
shutil.rmtree(d)
raise SystemExit(0 if ok else 1)
