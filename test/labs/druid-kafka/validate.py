#!/usr/bin/env python3
"""Scans the lab's Druid servers (at once) with apps.druid-kafka-jndi, with
and without --oob (the lab's interactsh-server), and checks: with --oob,
25.0.0 reports CVE-2023-25194 (kafka-clients looked up the sampler's
JndiLoginModule LDAP URL), certain; 26.0.0 nothing; and without --oob,
nothing anywhere (the check needs it). Pass yawast's path as the first
argument, or have it on PATH."""
import json, os, shutil, subprocess, sys, tempfile, time, urllib.request

RULE = "app.druid.cve-2023-25194"
OOB = ["--oob", "http://127.0.0.1:10220", "--oob-domain", "oast.example.com", "--oob-token", "lab-only-oob-token", "--oob-wait", "15s"]
TARGETS = [("25.0.0", "http://127.0.0.1:10221/", True), ("26.0.0", "http://127.0.0.1:10222/", False)]

yawast = sys.argv[1] if len(sys.argv) > 1 else shutil.which("yawast")
if not yawast:
    raise SystemExit("yawast not found (pass its path)")


def up(url):
    try:
        with urllib.request.urlopen(url + "status", timeout=10) as r:
            return r.status == 200
    except OSError:
        return False


for _ in range(150):  # Druid takes a minute to start
    if all(up(u) for _, u, _ in TARGETS):
        break
    time.sleep(4)
else:
    raise SystemExit("not every Druid server is up")

d = tempfile.mkdtemp()
procs = []
for name, url, vulnerable in TARGETS:
    for oob in (False, True):
        label = f"{name}, {'--oob' if oob else 'no --oob'}"
        out = os.path.join(d, "".join(c if c.isalnum() else "_" for c in label) + ".json")
        args = [yawast, "scan", url, "--checks", "recon.root,apps.druid-kafka-jndi", "--format", "json", "--output", out] + (OOB if oob else [])
        procs.append((label, vulnerable and oob, subprocess.Popen(args, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL), out))
ok = True
for label, want, p, out in procs:
    p.wait()
    got = [f["confidence"] for f in json.load(open(out))["findings"] if f["rule_id"] == RULE]
    good = got == (["certain"] if want else [])
    ok = ok and good
    print(f"{label}: {got or 'nothing'}" + ("" if good else f"   <-- want {'certain' if want else 'nothing'}"))
shutil.rmtree(d)
raise SystemExit(0 if ok else 1)
