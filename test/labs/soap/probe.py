#!/usr/bin/env python3
"""Scans the SOAP lab with yawast (WSDL discovery and the injection checks)
and compares the findings with what the lab expects. Pass yawast's path as
the first argument, or have it on PATH."""
import json, os, shutil, subprocess, sys, tempfile

yawast = sys.argv[1] if len(sys.argv) > 1 else shutil.which("yawast")
if not yawast:
    raise SystemExit("yawast not found (pass its path)")
EXPECTED = {
    8801: {("http.files.api-description", ""), ("inject.sqli", "GetItem/id")},
    8802: {("http.files.api-description", ""), ("inject.sqli", "lookup/username")},
}
ok = True
for port, want in EXPECTED.items():
    with tempfile.TemporaryDirectory() as d:
        out = os.path.join(d, "report.json")
        subprocess.run([yawast, "scan", f"http://127.0.0.1:{port}/", "--level", "intrusive", "--checks",
                        "recon.root,discovery.crawl,discovery.wsdl,inject.sqli,inject.xxe,inject.cmdi",
                        "--format", "json", "-o", out], check=False, capture_output=True)
        report = json.load(open(out))
    got = {(f["rule_id"], f["location"].get("parameter", "")) for f in report["findings"]}
    flag = "" if got == want else "   <-- UNEXPECTED"
    ok = ok and got == want
    print(f"{'php  ' if port == 8801 else 'spyne'}: {sorted(got)}{flag}")
raise SystemExit(0 if ok else 1)
