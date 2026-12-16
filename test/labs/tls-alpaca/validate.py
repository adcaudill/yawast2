#!/usr/bin/env python3
"""Checks tls.alpaca-services against the lab: with the lab CA as the trust
store, Pure-FTPd on 21 (the site's certificate, any ALPN) is reported, and
vsftpd on 990 (the site's certificate, refusing ALPN other than ftp) and
the IMAPS server on 993 (another name's certificate) aren't; with
Mozilla's store, which doesn't trust the lab CA, nothing is. Pass yawast's
path as the first argument, or have it on PATH. Run from this directory."""
import json, os, shutil, subprocess, sys, tempfile

yawast = sys.argv[1] if len(sys.argv) > 1 else shutil.which("yawast")
if not yawast:
    raise SystemExit("yawast not found (pass its path)")


def scan(d, trust=None):
    out = os.path.join(d, "report.json")
    args = [yawast, "scan", "https://alpaca.localtest.me:9581/", "--checks", "tls.alpaca-services", "--format", "json", "--output", out]
    if trust:
        args += ["--trust-store", trust]
    subprocess.run(args, check=False, capture_output=True)
    return [f for f in json.load(open(out))["findings"] if f["rule_id"] == "tls.alpaca.cross-service"]


problems = []
with tempfile.TemporaryDirectory() as d:
    roots = os.path.join(d, "roots.json")
    subprocess.run(["docker", "compose", "cp", "site:/pki/roots.json", roots], check=True, capture_output=True)
    found = scan(d, roots)
    services = found[0]["evidence"]["data"].get("services") if found else None
    if services != "ftp (21, STARTTLS)":
        problems.append(f"lab CA trusted: services {services}, want ftp (21, STARTTLS) alone")
    if scan(d):
        problems.append("Mozilla's store: reported a certificate it doesn't trust")
print(f"reported: {services}")
print("ok" if not problems else "\n".join(problems))
raise SystemExit(0 if not problems else 1)
