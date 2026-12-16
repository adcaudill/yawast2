#!/usr/bin/env python3
"""Scans the TLS vulnerability lab with yawast, three times per server, and
compares the findings with what each release should show: each flaw on the
release that has it, and not on the one that fixed it. Pass yawast's path
as the first argument, or have it on PATH."""
import json, os, shutil, subprocess, sys, tempfile

yawast = sys.argv[1] if len(sys.argv) > 1 else shutil.which("yawast")
if not yawast:
    raise SystemExit("yawast not found (pass its path)")

VULNS = "tls.heartbleed,tls.ccs-injection,tls.padding-oracle"
# (name, target, checks, rules wanted, rules not wanted)
CASES = [
    ("OpenSSL 1.0.1f", "tls:9501", f"tls.config,tls.features,{VULNS}",
     {"tls.heartbleed", "tls.ccs-injection", "tls.protocol.sslv2", "tls.drown", "tls.protocol.sslv3", "tls.poodle",
      "tls.compression", "tls.protocol.no-fallback-scsv", "tls.heartbeat", "tls.npn", "tls.renegotiation.client",
      "tls.cbc.padding-oracle"},
     {"tls.renegotiation.insecure"}),
    ("OpenSSL 1.0.1g", "tls:9503", VULNS, {"tls.ccs-injection", "tls.cbc.padding-oracle"}, {"tls.heartbleed"}),
    ("OpenSSL 1.0.1h", "tls:9504", f"tls.features,{VULNS}", {"tls.protocol.no-fallback-scsv", "tls.cbc.padding-oracle"},
     {"tls.heartbleed", "tls.ccs-injection"}),
    ("OpenSSL 1.0.1u", "tls:9502", f"tls.config,tls.features,{VULNS}", set(),
     {"tls.heartbleed", "tls.ccs-injection", "tls.protocol.sslv2", "tls.drown", "tls.protocol.no-fallback-scsv",
      "tls.renegotiation.insecure", "tls.cbc.padding-oracle"}),
    ("secp160r1", "tls:9505", "tls.config", {"tls.ecdh.weak-group"}, set()),
    ("OpenSSL 0.9.8k", "tls:9506", "tls.features", {"tls.renegotiation.insecure"}, set()),
    ("OpenSSL 1.0.2g", "tls:9511", "tls.padding-oracle", {"tls.cbc.padding-oracle"}, set()),
    ("OpenSSL 1.0.2h", "tls:9512", "tls.padding-oracle", set(), {"tls.cbc.padding-oracle"}),
    ("Apache 2.4.63", "http:9521", "tls.opossum", {"tls.opossum"}, set()),
    ("Apache 2.4.64", "http:9522", "tls.opossum", set(), {"tls.opossum"}),
]


def scan(target, checks):
    kind, port = target.split(":")
    with tempfile.TemporaryDirectory() as d:
        out = os.path.join(d, "report.json")
        args = ["tls", f"127.0.0.1:{port}"] if kind == "tls" else ["scan", f"http://127.0.0.1:{port}/"]
        subprocess.run([yawast, *args, "--checks", checks, "--format", "json", "--output", out],
                       check=False, capture_output=True)
        return {f["rule_id"] for f in json.load(open(out))["findings"]}


ok = True
for name, target, checks, want, unwanted in CASES:
    problems = set()
    for _ in range(3):
        got = scan(target, checks)
        problems |= {f"missing {r}" for r in want - got} | {f"unexpected {r}" for r in unwanted & got}
    ok = ok and not problems
    print(f"{name:16} {'ok' if not problems else '; '.join(sorted(problems))}")
raise SystemExit(0 if ok else 1)
