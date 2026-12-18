#!/usr/bin/env python3
"""Scans the lab's Struts apps (at once; forms at --level intrusive, where
they are posted) with the generic checks and checks each finding, certain:
inject.ssti's expression language (inject.el or inject.ssti) on S2-001's
username and password, S2-007's age (a quoted string), S2-012's name (in
the redirect), S2-013's a, S2-048's name (with the form filled), S2-053's
redirectUri, and S2-059's id; and inject.deserialization on S2-052's XML
body (the REST plugin's XStream). Pass yawast's path as the first argument,
or have it on PATH."""
import json, os, shutil, subprocess, sys, tempfile, time, urllib.request

EL = {"inject.el", "inject.ssti"}
DESER = {"inject.deserialization"}
ORDER = ('<org.demo.rest.example.Order><id>3</id><clientName>Bob</clientName><amount>33</amount>'
         '</org.demo.rest.example.Order>')
TARGETS = [  # name, URL, extra scan arguments, the rules, expected parameters ("" for a body)
    ("S2-001", "http://127.0.0.1:10261/", ["--level", "intrusive"], EL, {"username", "password"}),
    ("S2-007", "http://127.0.0.1:10263/", ["--level", "intrusive"], EL, {"age"}),
    ("S2-012", "http://127.0.0.1:10264/", ["--level", "intrusive"], EL, {"name"}),
    ("S2-013", "http://127.0.0.1:10265/link.action?a=1", [], EL, {"a"}),
    ("S2-048", "http://127.0.0.1:10266/integration/editGangster.action", ["--level", "intrusive"], EL, {"name"}),
    ("S2-053", "http://127.0.0.1:10262/hello.action", ["--level", "intrusive"], EL, {"redirectUri"}),
    ("S2-059", "http://127.0.0.1:10268/?id=1", [], EL, {"id"}),
    ("S2-052", "http://127.0.0.1:10267/orders/3/edit", ["--method", "POST", "--content-type", "application/xml", "--data", ORDER,
                                                       "--level", "intrusive"], DESER, {""}),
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


for _ in range(90):
    if all(up(u) for _, u, *_ in TARGETS):
        break
    time.sleep(2)
else:
    raise SystemExit("not every app is up")

d = tempfile.mkdtemp()
procs = []
for name, url, extra, rules, want in TARGETS:
    out = os.path.join(d, name + ".json")
    checks = "recon.root,discovery.crawl,discovery.target,inject.ssti,inject.deserialization"
    args = [yawast, "scan", url] + extra + ["--checks", checks, "--format", "json", "--output", out]
    procs.append((name, rules, want, subprocess.Popen(args, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL), out))
ok = True
for name, rules, want, p, out in procs:
    p.wait()
    fs = [f for f in json.load(open(out))["findings"] if f["rule_id"] in rules]
    got = {f["location"].get("parameter") or "" for f in fs}
    good = got == want and all(f["confidence"] == "certain" for f in fs)
    ok = ok and good
    print(f"{name}: {sorted(got) or 'nothing'}" + ("" if good else f"   <-- want {sorted(want)}, certain"))
shutil.rmtree(d)
raise SystemExit(0 if ok else 1)
