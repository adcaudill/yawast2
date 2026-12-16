#!/usr/bin/env python3
"""Scans the STARTTLS injection lab with yawast's tls.starttls-injection
check, three times each: Postfix 2.7.2 runs a NOOP sent with STARTTLS
after the handshake (CVE-2011-0411), and 2.7.3 doesn't. Pass yawast's path
as the first argument, or have it on PATH."""
import json, os, shutil, subprocess, sys, tempfile

yawast = sys.argv[1] if len(sys.argv) > 1 else shutil.which("yawast")
if not yawast:
    raise SystemExit("yawast not found (pass its path)")
EXPECTED = {9531: ("Postfix 2.7.2", True), 9532: ("Postfix 2.7.3", False)}
ok = True
for port, (name, vulnerable) in EXPECTED.items():
    results = []
    for _ in range(3):
        with tempfile.TemporaryDirectory() as d:
            out = os.path.join(d, "report.json")
            subprocess.run([yawast, "tls", f"127.0.0.1:{port}", "--starttls", "smtp", "--checks", "tls.starttls-injection",
                            "--format", "json", "--output", out], check=False, capture_output=True)
            report = json.load(open(out))
        results.append(any(f["rule_id"] == "tls.starttls.injection" for f in report["findings"]))
    good = results == [vulnerable] * 3
    ok = ok and good
    print(f"{name:14} {'vulnerable' if vulnerable else 'not vulnerable':15} {results}{'' if good else '   <-- UNEXPECTED'}")
# Without --starttls, the protocol is detected from Postfix's greeting.
with tempfile.TemporaryDirectory() as d:
    out = os.path.join(d, "report.json")
    subprocess.run([yawast, "tls", "127.0.0.1:9532", "--checks", "tls.certificate", "--format", "json", "--output", out],
                   check=False, capture_output=True)
    report = json.load(open(out))
detected = report["target"].startswith("smtp://") and any(o["kind"] == "tls.connection" for o in report["observations"])
ok = ok and detected
print(f"{'detection':14} {'smtp':15} {report['target']}{'' if detected else '   <-- UNEXPECTED'}")
raise SystemExit(0 if ok else 1)
