#!/usr/bin/env python3
"""Scans the lab with yawast's CSRF validation check and compares the
findings with what the lab expects. Pass yawast's path as the first
argument, or have it on PATH."""
import json, os, shutil, subprocess, sys, tempfile

yawast = sys.argv[1] if len(sys.argv) > 1 else shutil.which("yawast")
if not yawast:
    raise SystemExit("yawast not found (pass its path)")
EXPECTED = {8701: {"/exempt", "/api/exempt"}, 8702: {"/unchecked", "/api/unchecked"}}
ok = True
for port, want in EXPECTED.items():
    with tempfile.TemporaryDirectory() as d:
        out = os.path.join(d, "report.json")
        subprocess.run([yawast, "scan", f"http://127.0.0.1:{port}/", "--level", "intrusive", "--render", "always",
                        "--checks", "recon.root,discovery.crawl,discovery.render,http.csrf.validation",
                        "--format", "json", "-o", out],
                       check=False, capture_output=True)
        report = json.load(open(out))
    got = {f["location"]["url"].split(str(port), 1)[1] for f in report["findings"]
           if f["rule_id"].startswith("http.csrf.")}
    flag = "" if got == want else "   <-- UNEXPECTED"
    ok = ok and got == want
    print(f"{'django' if port == 8701 else 'flask '}: reported {sorted(got)}{flag}")
raise SystemExit(0 if ok else 1)
