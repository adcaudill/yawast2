#!/usr/bin/env python3
"""Scans the lab's two JBoss AS 6.1.0 servers (at once) with
apps.jboss-invoker, with and without --oob (the lab's interactsh-server),
and checks: with the HTTP invoker, CVE-2017-12149 (/invoker/readonly) and
CVE-2015-7501 (the JMX invoker servlet), firm without --oob and certain
with it (the server looked up the URLDNS object's host); without the
invoker, nothing. Pass yawast's path as the first argument, or have it on
PATH."""
import json, os, shutil, subprocess, sys, tempfile, time, urllib.request

READONLY, JMX = "app.jboss.cve-2017-12149", "app.jboss.cve-2015-7501"
OOB = ["--oob", "http://127.0.0.1:9760", "--oob-domain", "oast.lab", "--oob-token", "lab-only-oob-token", "--oob-wait", "10s"]
TARGETS = [  # name, URL, findings without --oob (with --oob, certain)
    ("with the invoker", "http://127.0.0.1:9761/", {READONLY: "firm", JMX: "firm"}),
    ("invoker removed", "http://127.0.0.1:9762/", {}),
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


for _ in range(150):  # JBoss takes a minute or two to start
    if all(up(u) for _, u, _ in TARGETS):
        break
    time.sleep(4)

d = tempfile.mkdtemp()
procs = []
for name, url, want in TARGETS:
    for oob in (False, True):
        expect = {r: ("certain" if oob else c) for r, c in want.items()}
        label = f"{name}, {'--oob' if oob else 'no --oob'}"
        out = os.path.join(d, "".join(c if c.isalnum() else "_" for c in label) + ".json")
        args = [yawast, "scan", url, "--checks", "recon.root,apps.jboss*", "--format", "json", "--output", out] + (OOB if oob else [])
        procs.append((label, expect, subprocess.Popen(args, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL), out))
ok = True
for label, want, p, out in procs:
    p.wait()
    rep = json.load(open(out))
    print(f"{label}:")
    got = {f["rule_id"]: f["confidence"] for f in rep["findings"] if f["rule_id"].startswith("app.jboss")}
    for r in sorted(set(got) | set(want)):
        mark = "" if got.get(r) == want.get(r) else f"   <-- want {want.get(r, 'nothing')}"
        ok = ok and not mark
        print(f"  {r} {got.get(r, '-')}{mark}")
shutil.rmtree(d)
raise SystemExit(0 if ok else 1)
