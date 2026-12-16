#!/usr/bin/env python3
"""Scans the lab application with --tls-hosts target and all: by default
only the target's TLS is checked; with all, its three other first-party
hosts are too, the third-party one isn't, and tls.hosts.inconsistent names
the two configured differently (static, with TLS 1.0, 1.1, and CBC;
login, TLS 1.3 alone) and not the API, which matches. Pass yawast's path
as the first argument, or have it on PATH."""
import json, os, shutil, subprocess, sys, tempfile

yawast = sys.argv[1] if len(sys.argv) > 1 else shutil.which("yawast")
if not yawast:
    raise SystemExit("yawast not found (pass its path)")
TARGET = "https://app.localtest.me:9561/"


def scan(mode):
    with tempfile.TemporaryDirectory() as d:
        out = os.path.join(d, "report.json")
        subprocess.run([yawast, "scan", TARGET, "--tls-hosts", mode, "--format", "json", "--output", out],
                       check=False, capture_output=True)
        return json.load(open(out))


def scanned(rep):
    return sorted({o["subject"] for o in rep["observations"] if o["kind"] == "tls.protocol"})


problems = []
one = scan("target")
if scanned(one) != ["app.localtest.me:9561"]:
    problems.append(f"target: scanned {scanned(one)}")
if any(f["rule_id"] == "tls.hosts.inconsistent" for f in one["findings"]):
    problems.append("target: an inconsistency finding without --tls-hosts all")

every = scan("all")
want = ["api.localtest.me:9562", "app.localtest.me:9561", "login.localtest.me:9564", "static.localtest.me:9563"]
if scanned(every) != want:
    problems.append(f"all: scanned {scanned(every)}")
found = [f for f in every["findings"] if f["rule_id"] == "tls.hosts.inconsistent"]
if len(found) != 1:
    problems.append(f"all: {len(found)} inconsistency findings")
else:
    data = found[0]["evidence"]["data"]
    if data.get("hosts") != "login.localtest.me:9564, static.localtest.me:9563":
        problems.append(f"all: hosts {data.get('hosts')}")
    if "also offers TLS 1.0, TLS 1.1" not in data.get("static.localtest.me:9563", ""):
        problems.append(f"all: static {data.get('static.localtest.me:9563')}")
    if "doesn't offer TLS 1.2" not in data.get("login.localtest.me:9564", ""):
        problems.append(f"all: login {data.get('login.localtest.me:9564')}")
if not any(f["rule_id"] == "tls.protocol.deprecated" and "static.localtest.me" in f["location"]["url"] for f in every["findings"]):
    problems.append("all: the static host's own TLS 1.0 finding is missing")
if any("cdn.jsdelivr.net" in s for s in scanned(every)):
    problems.append("all: the third-party host was scanned")
print("ok" if not problems else "\n".join(problems))
raise SystemExit(0 if not problems else 1)
