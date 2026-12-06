#!/usr/bin/env python3
"""Scans the lab with yawast's prototype pollution check and compares the
findings with what the lab expects. Pass yawast's path as the first
argument, or have it on PATH."""
import json, os, shutil, subprocess, sys, tempfile

yawast = sys.argv[1] if len(sys.argv) > 1 else shutil.which("yawast")
if not yawast:
    raise SystemExit("yawast not found (pass its path)")
EXPECTED = {("/deparam-0.5.1.html", "query", "__proto__[x]"), ("/deparam-0.5.1.html", "query", "constructor[prototype][x]")}

with tempfile.TemporaryDirectory() as d:
    out = os.path.join(d, "report.json")
    subprocess.run([yawast, "scan", "http://127.0.0.1:8601/", "--checks",
                    "recon.root,discovery.crawl,inject.prototype-pollution", "--format", "json", "-o", out],
                   check=False, capture_output=True)
    report = json.load(open(out))
got = set()
for f in report["findings"]:
    if f["rule_id"] == "inject.prototype-pollution.client":
        loc = f["location"]
        got.add((loc["url"].split("8601", 1)[1].split("?")[0], loc["parameter_in"], loc["parameter"]))
for item in sorted(got | EXPECTED):
    mark = "ok" if item in got and item in EXPECTED else "MISSING" if item in EXPECTED else "UNEXPECTED"
    print(f"{mark:10} {item[0]:24} {item[1]:9} {item[2]}")
raise SystemExit(0 if got == EXPECTED else 1)
