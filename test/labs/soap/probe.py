#!/usr/bin/env python3
"""Scans the SOAP lab with yawast (WSDL discovery, the injection checks,
and SOAP action spoofing) and compares the findings with what the lab
expects. Pass yawast's path as the first argument, or have it on PATH."""
import json, os, shutil, subprocess, sys, tempfile

yawast = sys.argv[1] if len(sys.argv) > 1 else shutil.which("yawast")
if not yawast:
    raise SystemExit("yawast not found (pass its path)")
CHECKS = "recon.root,discovery.crawl,discovery.wsdl,inject.sqli,inject.xxe,inject.cmdi,http.soap-action"
# name: (target, extra arguments, expected (rule, parameter) pairs)
SERVICES = {
    "php": ("http://127.0.0.1:8801/", [],
            {("http.files.api-description", ""), ("inject.sqli", "GetItem/id"), ("http.soap.action-spoofing", "")}),
    "spyne": ("http://127.0.0.1:8802/", [],
              {("http.files.api-description", ""), ("inject.sqli", "lookup/username"), ("http.soap.action-spoofing", "")}),
    # CXF's endpoint doesn't look like one (no .asmx), so its WSDL is given;
    # CXF refuses a SOAPAction that doesn't match the body.
    "cxf": ("http://127.0.0.1:8803/catalog", ["--wsdl", "http://127.0.0.1:8803/catalog?wsdl"], set()),
}
ok = True
for name, (target, extra, want) in SERVICES.items():
    with tempfile.TemporaryDirectory() as d:
        out = os.path.join(d, "report.json")
        subprocess.run([yawast, "scan", target, "--level", "intrusive", "--checks", CHECKS, *extra,
                        "--format", "json", "-o", out], check=False, capture_output=True)
        report = json.load(open(out))
    got = {(f["rule_id"], f["location"].get("parameter", "")) for f in report["findings"]}
    flag = "" if got == want else "   <-- UNEXPECTED"
    ok = ok and got == want
    print(f"{name:6}: {sorted(got)}{flag}")
raise SystemExit(0 if ok else 1)
