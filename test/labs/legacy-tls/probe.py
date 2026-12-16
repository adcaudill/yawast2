#!/usr/bin/env python3
"""Scans the legacy TLS lab with yawast's certificate check and compares the
certificates it judged with what the lab expects: the DSA certificate Go's
TLS can't read, and both certificates of the dual server. Pass yawast's path
as the first argument, or have it on PATH."""
import json, os, shutil, subprocess, sys, tempfile

yawast = sys.argv[1] if len(sys.argv) > 1 else shutil.which("yawast")
if not yawast:
    raise SystemExit("yawast not found (pass its path)")
# The subjects of the certificates judged, from the tls.cert.untrusted
# findings (every certificate in the lab is self-signed).
EXPECTED = {
    8901: {"dsa.lab.test (leaf)"},
    8902: {"rsa-only.lab.test (leaf)", "localhost (leaf) [the ECDSA certificate, served to clients that ask for ECDSA]"},
}
ok = True
for port, want in EXPECTED.items():
    with tempfile.TemporaryDirectory() as d:
        out = os.path.join(d, "report.json")
        subprocess.run([yawast, "scan", f"https://127.0.0.1:{port}/", "--checks", "tls.certificate",
                        "--format", "json", "-o", out], check=False, capture_output=True)
        report = json.load(open(out))
    got = {f.get("key", "") for f in report["findings"] if f["rule_id"] == "tls.cert.untrusted"}
    flag = "" if got == want else "   <-- UNEXPECTED"
    ok = ok and got == want
    print(f"{'dsa ' if port == 8901 else 'dual'}: {sorted(got)}{flag}")
raise SystemExit(0 if ok else 1)
