#!/usr/bin/env python3
"""Scans the lab's H2 consoles (at once) with apps.h2-console, with and
without --oob (the lab's interactsh-server), and checks: 1.4.197 reports
CVE-2018-10054 (an in-memory database's INIT computed a product), 2.0.204
and 2.0.206 CVE-2022-23221 (the same, past FORBID_CREATION), and with
--oob, 1.4.197 and 2.0.204 also CVE-2021-42392 (a JNDI lookup of an LDAP
URL); 2.1.210 nothing. All certain. Pass yawast's path as the first
argument, or have it on PATH."""
import json, os, shutil, subprocess, sys, tempfile, time, urllib.request

MEM, CREATION, JNDI = "app.h2.cve-2018-10054", "app.h2.cve-2022-23221", "app.h2.cve-2021-42392"
OOB = ["--oob", "http://127.0.0.1:9390", "--oob-domain", "oast.lab", "--oob-token", "lab-only-oob-token", "--oob-wait", "10s"]
TARGETS = [  # name, URL, findings without --oob, and what --oob adds
    ("1.4.197", "http://127.0.0.1:9394/", {MEM}, {JNDI}),
    ("2.0.204", "http://127.0.0.1:9391/", {CREATION}, {JNDI}),
    ("2.0.206", "http://127.0.0.1:9392/", {CREATION}, set()),
    ("2.1.210", "http://127.0.0.1:9393/", set(), set()),
]

yawast = sys.argv[1] if len(sys.argv) > 1 else shutil.which("yawast")
if not yawast:
    raise SystemExit("yawast not found (pass its path)")


def up(url):
    try:
        with urllib.request.urlopen(url + "h2-console/", timeout=10) as r:
            return r.status == 200
    except OSError:
        return False


for _ in range(150):  # Spring Boot takes a minute to start
    if all(up(u) for _, u, _, _ in TARGETS):
        break
    time.sleep(4)

d = tempfile.mkdtemp()
procs = []
for name, url, base, extra in TARGETS:
    for oob in (False, True):
        expect = {r: "certain" for r in (base | extra if oob else base)}
        label = f"{name}, {'--oob' if oob else 'no --oob'}"
        out = os.path.join(d, "".join(c if c.isalnum() else "_" for c in label) + ".json")
        args = [yawast, "scan", url, "--checks", "recon.root,apps.h2-console", "--format", "json", "--output", out] + (OOB if oob else [])
        procs.append((label, expect, subprocess.Popen(args, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL), out))
ok = True
for label, want, p, out in procs:
    p.wait()
    rep = json.load(open(out))
    print(f"{label}:")
    got = {f["rule_id"]: f["confidence"] for f in rep["findings"] if f["rule_id"].startswith("app.h2")}
    for r in sorted(set(got) | set(want)):
        mark = "" if got.get(r) == want.get(r) else f"   <-- want {want.get(r, 'nothing')}"
        ok = ok and not mark
        print(f"  {r} {got.get(r, '-')}{mark}")
shutil.rmtree(d)
raise SystemExit(0 if ok else 1)
