#!/usr/bin/env python3
"""Scans the lab's four OFBiz servers (at once) with apps.ofbiz, with and
without --oob (the lab's interactsh-server), and checks the findings:
17.12.01 XML-RPC without credentials (CVE-2020-9496); 18.12.09 the
authentication bypass (CVE-2023-51467) and XML-RPC through it
(CVE-2023-49070); 18.12.10 the bypass alone (XML-RPC is gone); 18.12.14
nothing. XML-RPC findings are certain with --oob (the server looked up the
URLDNS object's host) and firm without. Pass yawast's path as the first
argument, or have it on PATH."""
import json, os, shutil, ssl, subprocess, sys, tempfile, time, urllib.request

BYPASS, RPC, RPC_AUTH = "app.ofbiz.cve-2023-51467", "app.ofbiz.cve-2020-9496", "app.ofbiz.cve-2023-49070"
OOB = ["--oob", "http://127.0.0.1:9790", "--oob-domain", "oast.lab", "--oob-token", "lab-only-oob-token", "--oob-wait", "10s"]
TARGETS = [  # name, URL, findings without --oob (with --oob, the XML-RPC ones certain)
    ("17.12.01", "https://127.0.0.1:9791/", {RPC: "firm"}),
    ("18.12.09", "https://127.0.0.1:9792/", {BYPASS: "certain", RPC_AUTH: "firm"}),
    ("18.12.10", "https://127.0.0.1:9793/", {BYPASS: "certain"}),
    ("18.12.14", "https://127.0.0.1:9794/", {}),
]

yawast = sys.argv[1] if len(sys.argv) > 1 else shutil.which("yawast")
if not yawast:
    raise SystemExit("yawast not found (pass its path)")
ctx = ssl._create_unverified_context()


def up(url):
    try:
        with urllib.request.urlopen(url + "webtools/control/main", context=ctx, timeout=10) as r:
            return r.status == 200
    except OSError:
        return False


for _ in range(150):  # OFBiz takes a few minutes to start
    if all(up(u) for _, u, _ in TARGETS):
        break
    time.sleep(4)

d = tempfile.mkdtemp()
procs = []
for name, url, want in TARGETS:
    for oob in (False, True):
        expect = {r: ("certain" if oob and r != BYPASS else c) for r, c in want.items()}
        label = f"{name}, {'--oob' if oob else 'no --oob'}"
        out = os.path.join(d, "".join(c if c.isalnum() else "_" for c in label) + ".json")
        args = [yawast, "scan", url, "--checks", "recon.root,apps.ofb*", "--format", "json", "--output", out] + (OOB if oob else [])
        procs.append((label, expect, subprocess.Popen(args, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL), out))
ok = True
for label, want, p, out in procs:
    p.wait()
    rep = json.load(open(out))
    print(f"{label}:")
    got = {f["rule_id"]: f["confidence"] for f in rep["findings"] if f["rule_id"].startswith("app.ofbiz")}
    for r in sorted(set(got) | set(want)):
        mark = "" if got.get(r) == want.get(r) else f"   <-- want {want.get(r, 'nothing')}"
        ok = ok and not mark
        print(f"  {r} {got.get(r, '-')}{mark}")
shutil.rmtree(d)
raise SystemExit(0 if ok else 1)
