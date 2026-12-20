#!/usr/bin/env python3
"""Scans the lab's WebLogic servers (at once) with apps.weblogic, with and
without --oob (the lab's interactsh-server), and checks: 10.3.6 reports
CVE-2020-14882 (the console's home page served signed in, certain) and
CVE-2017-10271 (firm; certain with --oob, from XMLDecoder's DNS lookup);
12.2.1.3 CVE-2020-14882 only (wls-wsat isn't deployed). With --oob, both
report CVE-2020-14883 (a console handle that fetched a URL), and 10.3.6
CVE-2019-2725 (_async's XMLDecoder fetched one). And the generic
inject.ssrf, at UDDI Explorer's search (CVE-2014-4210, operator=): on
10.3.6 firm (a closed port's connection error), certain with --oob; on
12.2.1.3 nothing (UDDI Explorer is gone). Pass yawast's path
as the first argument, or have it on PATH."""
import json, os, shutil, subprocess, sys, tempfile, time, urllib.request

CONSOLE, WSAT = "app.weblogic.cve-2020-14882", "app.weblogic.cve-2017-10271"
HANDLE, ASYNC = "app.weblogic.cve-2020-14883", "app.weblogic.cve-2019-2725"
OOB = ["--oob", "http://127.0.0.1:9420", "--oob-domain", "oast.lab", "--oob-token", "lab-only-oob-token", "--oob-wait", "10s"]
UDDI = ("uddiexplorer/SearchPublicRegistries.jsp?rdoSearch=name&txtSearchname=sdf&txtSearchkey=&txtSearchfor="
        "&selfor=Business+location&btnSubmit=Search&operator=http://www-3.ibm.com/services/uddi/inquiryapi")
SSRF = "inject.ssrf"
TARGETS = [  # name, URL, findings without --oob, and their confidence with it
    ("10.3.6", "http://127.0.0.1:9421/", {CONSOLE: "certain", WSAT: "firm"},
     {CONSOLE: "certain", WSAT: "certain", HANDLE: "certain", ASYNC: "certain"}),
    ("12.2.1.3", "http://127.0.0.1:9422/", {CONSOLE: "certain"}, {CONSOLE: "certain", HANDLE: "certain"}),
]

yawast = sys.argv[1] if len(sys.argv) > 1 else shutil.which("yawast")
if not yawast:
    raise SystemExit("yawast not found (pass its path)")


def up(url):
    try:
        with urllib.request.urlopen(url + "console/login/LoginForm.jsp", timeout=10) as r:
            return r.status == 200
    except OSError:
        return False


for _ in range(180):  # WebLogic takes a few minutes to start (longer emulated)
    if all(up(u) for _, u, _, _ in TARGETS):
        break
    time.sleep(4)

d = tempfile.mkdtemp()
procs = []
for name, url, plain, with_oob in TARGETS:
    for oob in (False, True):
        expect = with_oob if oob else plain
        label = f"{name}, {'--oob' if oob else 'no --oob'}"
        out = os.path.join(d, "".join(c if c.isalnum() else "_" for c in label) + ".json")
        args = [yawast, "scan", url, "--checks", "recon.root,apps.weblogic", "--format", "json", "--output", out] + (OOB if oob else [])
        procs.append((label, expect, subprocess.Popen(args, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL), out))
        # The generic inject.ssrf at UDDI Explorer's search.
        gwant = {} if name != "10.3.6" else {SSRF: "certain" if oob else "firm"}
        gout = out + ".ssrf.json"
        gargs = [yawast, "scan", url + UDDI, "--checks", "recon.root,inject.ssrf", "--format", "json", "--output", gout] + (OOB if oob else [])
        procs.append((label + ", inject.ssrf", gwant, subprocess.Popen(gargs, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL), gout))
ok = True
for label, want, p, out in procs:
    p.wait()
    rep = json.load(open(out))
    print(f"{label}:")
    rank = {"tentative": 0, "firm": 1, "certain": 2}
    got = {}
    for f in rep["findings"]:  # the most confident finding per rule
        if f["rule_id"].startswith("app.weblogic") or (f["rule_id"] == SSRF and f["location"].get("parameter") == "operator"):
            if rank.get(f["confidence"], 0) >= rank.get(got.get(f["rule_id"]), -1):
                got[f["rule_id"]] = f["confidence"]
    for r in sorted(set(got) | set(want)):
        mark = "" if got.get(r) == want.get(r) else f"   <-- want {want.get(r, 'nothing')}"
        ok = ok and not mark
        print(f"  {r} {got.get(r, '-')}{mark}")
shutil.rmtree(d)
raise SystemExit(0 if ok else 1)
