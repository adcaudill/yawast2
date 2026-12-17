#!/usr/bin/env python3
"""Scans the lab's three Spark masters (at once) with apps.spark at --level
safe, with --oob (the lab's interactsh-server), and at --level intrusive,
and checks: 3.2.1 with ACLs reports CVE-2022-33891 (firm at safe, from its
version and a refused doAs; certain with --oob, from the lookup; certain at
intrusive, from timed sleeps); 3.2.1 without ACLs nothing; 3.2.2 nothing
(ruled out by its version). Pass yawast's path as the first argument, or
have it on PATH."""
import json, os, shutil, subprocess, sys, tempfile, time, urllib.request

RULE = "app.spark.cve-2022-33891"
OOB = ["--oob", "http://127.0.0.1:9800", "--oob-domain", "oast.lab", "--oob-token", "lab-only-oob-token", "--oob-wait", "10s"]
TARGETS = [("3.2.1, ACLs on", "http://127.0.0.1:9801/", True),
           ("3.2.1, ACLs off", "http://127.0.0.1:9802/", False),
           ("3.2.2, ACLs on", "http://127.0.0.1:9803/", False)]
MODES = [("safe", ["--level", "safe"], "firm"), ("--oob", ["--level", "safe"] + OOB, "certain"),
         ("intrusive", ["--level", "intrusive"], "certain")]

yawast = sys.argv[1] if len(sys.argv) > 1 else shutil.which("yawast")
if not yawast:
    raise SystemExit("yawast not found (pass its path)")


def up(url):
    try:
        with urllib.request.urlopen(url, timeout=5) as r:
            return r.status == 200
    except OSError:
        return False


for _ in range(60):
    if all(up(u) for _, u, _ in TARGETS):
        break
    time.sleep(2)

d = tempfile.mkdtemp()
procs = []
for name, url, vulnerable in TARGETS:
    for mode, args, conf in MODES:
        label = f"{name}, {mode}"
        out = os.path.join(d, "".join(c if c.isalnum() else "_" for c in label) + ".json")
        p = subprocess.Popen([yawast, "scan", url, "--checks", "recon.root,apps.spa*", "--format", "json", "--output", out] + args,
                             stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        procs.append((label, {RULE: conf} if vulnerable else {}, p, out))
ok = True
for label, want, p, out in procs:
    p.wait()
    rep = json.load(open(out))
    print(f"{label}:")
    got = {f["rule_id"]: f["confidence"] for f in rep["findings"] if f["rule_id"].startswith("app.spark")}
    for r in sorted(set(got) | set(want)):
        mark = "" if got.get(r) == want.get(r) else f"   <-- want {want.get(r, 'nothing')}"
        ok = ok and not mark
        print(f"  {r} {got.get(r, '-')}{mark}")
shutil.rmtree(d)
raise SystemExit(0 if ok else 1)
