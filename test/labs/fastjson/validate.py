#!/usr/bin/env python3
"""Scans the lab's fastjson apps (at once, at --level intrusive) with
inject.deserialization, posting the JSON body each serves (--data), and
checks: 1.2.24 reports fastjson's autoType (CVE-2017-18349), 1.2.45 its
1.2.47 bypass (a type loaded through java.lang.Class), both certain;
1.2.83 nothing. Pass yawast's path as the first argument, or have it on
PATH."""
import json, os, shutil, subprocess, sys, tempfile, time, urllib.request

TARGETS = [  # name, URL, the library the finding names (None: nothing)
    ("1.2.24", "http://127.0.0.1:10271/", "fastjson (autoType)"),
    ("1.2.45", "http://127.0.0.1:10272/", "fastjson (autoType bypass)"),
    ("1.2.83", "http://127.0.0.1:10273/", None),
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
    args = [yawast, "scan", url, "--method", "POST", "--data", '{"name":"Bob","age":25}', "--level", "intrusive",
            "--checks", "recon.root,discovery.target,inject.deserialization", "--format", "json", "--output", out]
    procs.append((name, want, subprocess.Popen(args, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL), out))
ok = True
for name, want, p, out in procs:
    p.wait()
    fs = [f for f in json.load(open(out))["findings"] if f["rule_id"] == "inject.deserialization"]
    got = sorted({f["evidence"]["data"].get("format", "") for f in fs})
    good = got == ([want] if want else []) and all(f["confidence"] == "certain" for f in fs)
    ok = ok and good
    print(f"{name}: {got or 'nothing'}" + ("" if good else f"   <-- want {want or 'nothing'}"))
shutil.rmtree(d)
raise SystemExit(0 if ok else 1)
