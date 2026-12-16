#!/usr/bin/env python3
"""Scans the MS-SQL lab with yawast tls --starttls mssql, whose TLS runs in
TDS PRELOGIN packets, and checks what it read: SQL Server's self-signed
certificate, TLS 1.2 alone with its suites (as nmap's ssl-enum-ciphers
reads them), and every check completing. Waits for SQL Server to start.
Pass yawast's path as the first argument, or have it on PATH."""
import json, os, shutil, socket, subprocess, sys, tempfile, time

yawast = sys.argv[1] if len(sys.argv) > 1 else shutil.which("yawast")
if not yawast:
    raise SystemExit("yawast not found (pass its path)")
PORT = 9541
# A PRELOGIN asking for encryption: SQL Server answers once it's ready.
PRELOGIN = bytes([0x12, 1, 0, 26, 0, 0, 1, 0, 0, 0, 11, 0, 6, 1, 0, 17, 0, 1, 0xff, 0, 0, 0, 0, 0, 0, 1])
for _ in range(60):
    try:
        with socket.create_connection(("127.0.0.1", PORT), timeout=5) as s:
            s.sendall(PRELOGIN)
            if s.recv(1)[:1] == b"\x04":
                break
    except OSError:
        pass
    time.sleep(5)
else:
    raise SystemExit("SQL Server didn't start")

with tempfile.TemporaryDirectory() as d:
    out = os.path.join(d, "report.json")
    subprocess.run([yawast, "tls", f"127.0.0.1:{PORT}", "--starttls", "mssql", "--format", "json", "--output", out],
                   check=False, capture_output=True)
    report = json.load(open(out))

problems = []
protocols = {o["value"]: o.get("items") or [] for o in report["observations"] if o["kind"] == "tls.protocol"}
if list(protocols) != ["TLS 1.2"] or "TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256" not in protocols["TLS 1.2"]:
    problems.append(f"protocols {protocols}")
subjects = [o.get("data", {}).get("subject", "") for o in report["observations"] if o["kind"] == "tls.certificate"]
if not any("SSL_Self_Signed_Fallback" in s for s in subjects):
    problems.append(f"certificate {subjects}")
rules = {f["rule_id"] for f in report["findings"]}
if "tls.cert.untrusted" not in rules:
    problems.append("missing tls.cert.untrusted (a self-signed certificate)")
stopped = [n for c in report.get("checks", []) for n in (c.get("notes") or []) if "did not complete" in n or "incomplete" in n]
if stopped:
    problems.append(f"checks stopped early: {stopped}")
print("SQL Server 2022 ", "ok" if not problems else "; ".join(problems))
raise SystemExit(0 if not problems else 1)
