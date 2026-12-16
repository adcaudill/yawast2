#!/usr/bin/env python3
"""Applies yawast's TLS remediation plan to a real server and checks it:
scans the weak nginx (9551), writes the nginx configuration yawast
proposes to hardened/tls.conf, restarts the hardened nginx (9552), and
rescans it. Every rule a step said it fixes must be gone, no client may
lose access (the simulation's promise, checked again on the real
server), and there must be nothing left to propose. Pass yawast's path as
the first argument, or have it on PATH. Run from this directory."""
import json, os, re, shutil, subprocess, sys, tempfile, time

yawast = sys.argv[1] if len(sys.argv) > 1 else shutil.which("yawast")
if not yawast:
    raise SystemExit("yawast not found (pass its path)")


def scan(port):
    with tempfile.TemporaryDirectory() as d:
        out = os.path.join(d, "report.json")
        subprocess.run([yawast, "scan", f"https://127.0.0.1:{port}/", "--checks", "tls.*,recon.*", "--format", "json",
                        "--output", out], check=False, capture_output=True)
        return json.load(open(out))


def remediation(rep):
    return next((o for o in rep["observations"] if o["kind"] == "tls.remediation"), None)


problems = []
weak = scan(9551)
plan = remediation(weak)
if not plan or plan["data"].get("server") != "nginx" or not plan["data"].get("configuration"):
    raise SystemExit(f"no nginx plan for the weak server: {plan}")
fixed = set()
for item in plan["items"]:
    if "lose access:" in item:
        problems.append("the plan locks clients out: " + item)
    for rules in re.findall(r"fixes ([^)]+)\)", item):
        fixed |= {r.strip() for r in rules.split(",") if r.strip().startswith("tls.") and " " not in r.strip()}
    if "tls.sigalg findings" in item:
        fixed |= {"tls.sigalg.sha1", "tls.sigalg.md5"}
print("plan:")
for item in plan["items"]:
    print("  ", item)

saved = open("hardened/tls.conf").read()
try:
    open("hardened/tls.conf", "w").write(plan["data"]["configuration"] + "\n")
    subprocess.run(["docker", "compose", "restart", "hardened"], check=True, capture_output=True)
    time.sleep(3)
    hard = scan(9552)
finally:
    open("hardened/tls.conf", "w").write(saved)

rules = {f["rule_id"] for f in hard["findings"]}
if left := fixed & rules:
    problems.append(f"still reported after the change: {sorted(left)}")
if "tls.client.cannot-connect" in rules - {f["rule_id"] for f in weak["findings"]}:
    problems.append("a client can no longer connect")
if (rest := remediation(hard)) is not None:
    problems.append(f"more proposed after the change: {rest['items']}")
grades = [next((o["value"] for o in r["observations"] if o["kind"] == "tls.grade"), "?") for r in (weak, hard)]
print(f"fixed {sorted(fixed)}; grade {grades[0]} -> {grades[1]}")
print("ok" if not problems else "\n".join(problems))
raise SystemExit(0 if not problems else 1)
