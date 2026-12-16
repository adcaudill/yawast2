#!/usr/bin/env python3
"""Scans the ROBOT lab with yawast's tls.robot check, three times each, and
compares the results with what each server should get: an oracle from
Erlang/OTP 20.1.6, none from 20.1.7 or OpenSSL, and the same through a
proxy that drops some connections. Pass yawast's path as the first
argument, or have it on PATH."""
import json, os, shutil, subprocess, sys, tempfile

yawast = sys.argv[1] if len(sys.argv) > 1 else shutil.which("yawast")
if not yawast:
    raise SystemExit("yawast not found (pass its path)")
EXPECTED = {  # port: (name, vulnerable)
    9491: ("OTP 20.1.6", True),
    9492: ("OTP 20.1.7", False),
    9493: ("OpenSSL", False),
    9494: ("OTP 20.1.7, flaky", False),
    9495: ("OTP 20.1.6, flaky", True),
}
ok = True
for port, (name, vulnerable) in EXPECTED.items():
    results = []
    for _ in range(3):
        with tempfile.TemporaryDirectory() as d:
            out = os.path.join(d, "report.json")
            subprocess.run([yawast, "tls", f"127.0.0.1:{port}", "--checks", "tls.robot", "--format", "json", "--output", out],
                           check=False, capture_output=True)
            report = json.load(open(out))
        results.append(any(f["rule_id"] == "tls.robot" for f in report["findings"]))
    good = results == [vulnerable] * 3
    ok = ok and good
    print(f"{name:18} {'vulnerable' if vulnerable else 'not vulnerable':15} {results}{'' if good else '   <-- UNEXPECTED'}")
raise SystemExit(0 if ok else 1)
