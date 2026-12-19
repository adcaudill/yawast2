#!/usr/bin/env python3
"""Scans the lab's Joomla sites (at once) with apps.joomla-fields, and
com_fields' ordering URL with the generic inject.sqli, and checks: 3.7.0
reports CVE-2017-8917 both ways (com_fields' ordering computing a product
into MySQL's error; inject.sqli certain on list[fullordering]), 3.7.1
nothing. Pass yawast's path as the
first argument, or have it on PATH."""
import json, os, shutil, subprocess, sys, tempfile, time, urllib.request

RULE = "app.joomla.cve-2017-8917"
TARGETS = [("3.7.0", "http://127.0.0.1:10021/", True), ("3.7.1", "http://127.0.0.1:10022/", False)]

yawast = sys.argv[1] if len(sys.argv) > 1 else shutil.which("yawast")
if not yawast:
    raise SystemExit("yawast not found (pass its path)")


def up(url):
    try:
        with urllib.request.urlopen(url, timeout=10) as r:
            return r.status == 200
    except OSError:
        return False


for _ in range(150):  # each site installs itself on first start
    if all(up(u) for _, u, _ in TARGETS):
        break
    time.sleep(2)

d = tempfile.mkdtemp()
FIELDS = "index.php?option=com_fields&view=fields&layout=modal&list[fullordering]=a.title"
procs = []
for name, url, vulnerable in TARGETS:
    out = os.path.join(d, "".join(c if c.isalnum() else "_" for c in name) + ".json")
    p = subprocess.Popen([yawast, "scan", url, "--checks", "recon.root,apps.joomla-fields", "--format", "json", "--output", out],
                         stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    procs.append((name, vulnerable, p, out))
    gout = out + ".generic.json"
    g = subprocess.Popen([yawast, "scan", url + FIELDS, "--checks", "recon.root,inject.sqli", "--format", "json", "--output", gout],
                         stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    procs.append((name + ", inject.sqli", vulnerable, g, gout))
ok = True
for name, vulnerable, p, out in procs:
    p.wait()
    fs = json.load(open(out))["findings"]
    if out.endswith(".generic.json"):
        got = sorted({f["location"].get("parameter") for f in fs if f["rule_id"] == "inject.sqli" and f["confidence"] == "certain"})
        good = got == (["list[fullordering]"] if vulnerable else [])
    else:
        got = sorted({f["rule_id"] for f in fs if f["rule_id"] == RULE})
        good = got == ([RULE] if vulnerable else [])
    ok = ok and good
    print(f"{name}: {got or 'nothing'}{'' if good else '   <-- UNEXPECTED'}")
shutil.rmtree(d)
raise SystemExit(0 if ok else 1)
