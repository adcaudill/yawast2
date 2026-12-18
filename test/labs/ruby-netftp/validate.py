#!/usr/bin/env python3
"""Scans the lab's Sinatra apps (at once, at --level intrusive) with
inject.cmdi and checks: CVE-2017-17405 on Ruby 2.4.1 (Net::FTP's
getbinaryfile opening a file name that starts with |) is found on file
(time-based, firm); 2.4.3 nothing. Pass yawast's path as the first
argument, or have it on PATH."""
import json, os, shutil, subprocess, sys, tempfile, time, urllib.request

DOWNLOAD = "download?uri=ftp://ftp:2121/&file=lab.txt"
TARGETS = [  # name, URL, expected inject.cmdi parameters
    ("Ruby 2.4.1", "http://127.0.0.1:10311/" + DOWNLOAD, {"file"}),
    ("Ruby 2.4.3", "http://127.0.0.1:10312/" + DOWNLOAD, set()),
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


for _ in range(90):  # Sinatra starts
    if all(up(u) for _, u, _ in TARGETS):
        break
    time.sleep(2)
else:
    raise SystemExit("not every app is up")

d = tempfile.mkdtemp()
procs = []
for name, url, want in TARGETS:
    out = os.path.join(d, "".join(c if c.isalnum() else "_" for c in name) + ".json")
    p = subprocess.Popen([yawast, "scan", url, "--level", "intrusive", "--checks", "recon.root,inject.cmdi", "--format", "json", "--output", out],
                         stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    procs.append((name, want, p, out))
ok = True
for name, want, p, out in procs:
    p.wait()
    fs = [f for f in json.load(open(out))["findings"] if f["rule_id"] == "inject.cmdi"]
    got = {f["location"].get("parameter") for f in fs}
    good = got == want
    ok = ok and good
    print(f"{name}: {sorted(got) or 'nothing'}" + ("" if good else f"   <-- want {sorted(want) or 'nothing'}"))
shutil.rmtree(d)
raise SystemExit(0 if ok else 1)
