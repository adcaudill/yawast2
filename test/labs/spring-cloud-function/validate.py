#!/usr/bin/env python3
"""Scans the lab's Spring Cloud Function apps (at once) with
apps.spring-cloud-function at --level safe, with --oob (the lab's
interactsh-server), and at --level intrusive, and checks: 3.2.2 reports
CVE-2022-22963 with --oob (a DNS lookup made from Java) and at intrusive
(timed sleeps), and nothing at safe without --oob; 3.2.3 nothing. Pass
yawast's path as the first argument, or have it on PATH."""
import json, os, shutil, subprocess, sys, tempfile, time, urllib.request

RULE = "app.spring-cloud-function.cve-2022-22963"
OOB = ["--oob", "http://127.0.0.1:9880", "--oob-domain", "oast.lab", "--oob-token", "lab-only-oob-token", "--oob-wait", "10s"]
TARGETS = [("3.2.2", "http://127.0.0.1:9881/", True), ("3.2.3", "http://127.0.0.1:9882/", False)]
MODES = [("safe", ["--level", "safe"], False), ("--oob", ["--level", "safe"] + OOB, True), ("intrusive", ["--level", "intrusive"], True)]

yawast = sys.argv[1] if len(sys.argv) > 1 else shutil.which("yawast")
if not yawast:
    raise SystemExit("yawast not found (pass its path)")


def up(url):
    req = urllib.request.Request(url + "uppercase", data=b"x", headers={"Content-Type": "text/plain"})
    try:
        with urllib.request.urlopen(req, timeout=10) as r:
            return r.status == 200
    except OSError:
        return False


for _ in range(90):  # Spring Boot takes a while
    if all(up(u) for _, u, _ in TARGETS):
        break
    time.sleep(2)

d = tempfile.mkdtemp()
procs = []
for name, url, vulnerable in TARGETS:
    for mode, args, shows in MODES:
        label = f"{name}, {mode}"
        out = os.path.join(d, "".join(c if c.isalnum() else "_" for c in label) + ".json")
        p = subprocess.Popen([yawast, "scan", url, "--checks", "recon.root,apps.spring-cloud*", "--format", "json", "--output", out] + args,
                             stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        procs.append((label, vulnerable and shows, p, out))
ok = True
for label, want, p, out in procs:
    p.wait()
    rep = json.load(open(out))
    got = sorted({f["rule_id"] for f in rep["findings"] if f["rule_id"] == RULE})
    good = got == ([RULE] if want else [])
    ok = ok and good
    print(f"{label}: {got or 'nothing'}{'' if good else '   <-- UNEXPECTED'}")
shutil.rmtree(d)
raise SystemExit(0 if ok else 1)
