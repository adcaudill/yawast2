#!/usr/bin/env python3
"""Scans the lab's servers that reproduce badssl.com's cases with yawast's
tls.config check and compares the findings with what each should get:
3DES and RC4 as a fallback or negotiated, DH groups (the server's own and
nginx's built-in prime), and, behind a proxy that drops some connections
without a word, the same results as without it. Pass yawast's path as the
first argument, or have it on PATH."""
import json, os, shutil, subprocess, sys, tempfile

yawast = sys.argv[1] if len(sys.argv) > 1 else shutil.which("yawast")
if not yawast:
    raise SystemExit("yawast not found (pass its path)")


def scan(port):
    with tempfile.TemporaryDirectory() as d:
        out = os.path.join(d, "report.json")
        subprocess.run([yawast, "tls", f"127.0.0.1:{port}", "--checks", "tls.config", "--format", "json", "--output", out],
                       check=False, capture_output=True)
        return json.load(open(out))


def findings(r):
    return {f["rule_id"]: f["evidence"].get("data") or {} for f in r["findings"]}


def protocols(r):
    return {o["value"]: sorted(o.get("items") or []) for o in r["observations"] if o["kind"] == "tls.protocol"}


# port: (name, rules wanted, rules not wanted, data checks)
CASES = {
    9481: ("3des-fallback", {"tls.cipher.3des.fallback", "tls.cipher.no-forward-secrecy.fallback"},
           {"tls.cipher.3des", "tls.cipher.no-forward-secrecy", "tls.protocol.intolerance"}, {}),
    9482: ("3des-only", {"tls.cipher.3des"}, {"tls.cipher.3des.fallback"},
           {"tls.cipher.3des": ("negotiated_by", "OpenSSL 1.0.1")}),
    9483: ("rc4-fallback", {"tls.cipher.rc4.fallback"}, {"tls.cipher.rc4"}, {}),
    9484: ("rc4-only", {"tls.cipher.rc4"}, {"tls.cipher.rc4.fallback"},
           {"tls.cipher.rc4": ("negotiated_by", "OpenSSL 1.0.1")}),
    9485: ("dh1024", {"tls.dh.weak"}, {"tls.dh.known-prime", "tls.protocol.no-modern", "tls.protocol.intolerance"}, {}),
    9486: ("nginx-dh", {"tls.dh.weak", "tls.dh.known-prime"}, set(),
           {"tls.dh.known-prime": ("group", "nginx default")}),
}
ok = True
reports = {}
for port, (name, want, unwanted, checks) in CASES.items():
    r = reports[port] = scan(port)
    got = findings(r)
    bad = [f"missing {w}" for w in sorted(want - got.keys())] + [f"unexpected {u}" for u in sorted(unwanted & got.keys())]
    for rule, (key, text) in checks.items():
        if text not in got.get(rule, {}).get(key, ""):
            bad.append(f"{rule}: {key} lacks {text!r}")
    ok = ok and not bad
    print(f"{name:14} {'ok' if not bad else '; '.join(bad)}")

# The flaky path: the same protocols and suites as dh1024 directly, and no
# intolerance, on each of three runs.
for run in range(1, 4):
    r = scan(9487)
    bad = []
    if protocols(r) != protocols(reports[9485]):
        bad.append(f"protocols {protocols(r)} != {protocols(reports[9485])}")
    if "tls.protocol.intolerance" in findings(r):
        bad.append("unexpected tls.protocol.intolerance " + json.dumps(findings(r)["tls.protocol.intolerance"]))
    ok = ok and not bad
    print(f"flaky run {run}    {'ok' if not bad else '; '.join(bad)}")
raise SystemExit(0 if ok else 1)
