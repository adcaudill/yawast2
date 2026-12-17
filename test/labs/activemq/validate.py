#!/usr/bin/env python3
"""Scans the lab's ActiveMQ brokers with apps.activemq, without and with
--oob (the lab's interactsh-server), and checks: 5.17.3 reports
CVE-2023-46604 (firm from its version; certain with --oob, the broker
having fetched the URL it was told to); 6.1.1 reports nothing. The check
uses 61616 on the target's host, so the brokers take turns: 5.17.3 first
(compose's default), then this stops it and starts 6.1.1 (the "fixed"
profile) on the same ports. Run from the lab's directory, with docker.
Pass yawast's path as the first argument, or have it on PATH."""
import json, os, shutil, socket, subprocess, sys, tempfile, time

RULE = "app.activemq.cve-2023-46604"
CONSOLE = "http://127.0.0.1:9891/"
OOB = ["--oob", "http://127.0.0.1:9890", "--oob-domain", "oast.lab", "--oob-token", "lab-only-oob-token", "--oob-wait", "10s"]
HERE = os.path.dirname(os.path.abspath(__file__))

yawast = sys.argv[1] if len(sys.argv) > 1 else shutil.which("yawast")
if not yawast:
    raise SystemExit("yawast not found (pass its path)")


def broker_version():
    try:
        with socket.create_connection(("127.0.0.1", 61616), timeout=5) as s:
            s.settimeout(5)
            b = s.recv(4096)
        i = b.find(b"ProviderVersion")
        return b[i + 18:i + 18 + b[i + 17]].decode() if i >= 0 else ""
    except OSError:
        return ""


def wait_for(version):
    for _ in range(90):
        if broker_version() == version:
            time.sleep(5)  # the console comes up after the broker
            return True
        time.sleep(2)
    return False


def scan(args):
    d = tempfile.mkdtemp()
    out = os.path.join(d, "r.json")
    subprocess.run([yawast, "scan", CONSOLE, "--checks", "recon.root,apps.activemq", "--format", "json", "--output", out] + args,
                   stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    rep = json.load(open(out))
    shutil.rmtree(d)
    return {f["rule_id"]: f["confidence"] for f in rep["findings"] if f["rule_id"] == RULE}


def compose(*args):
    subprocess.run(["docker", "compose", "-f", os.path.join(HERE, "compose.yaml"), *args], check=True,
                   stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)


ok = True
for version, before, want in [("5.17.3", None, {"safe": "firm", "--oob": "certain"}),
                              ("6.1.1", lambda: (compose("stop", "activemq-5173"), compose("--profile", "fixed", "up", "-d", "activemq-611")),
                               {"safe": None, "--oob": None})]:
    if before:
        before()
    if not wait_for(version):
        print(f"{version}: the broker didn't come up   <-- UNEXPECTED")
        ok = False
        continue
    for mode, args in (("safe", []), ("--oob", OOB)):
        got = scan(args).get(RULE)
        good = got == want[mode]
        ok = ok and good
        print(f"{version}, {mode}: {got or 'nothing'}{'' if good else f'   <-- want {want[mode] or 'nothing'}'}")
raise SystemExit(0 if ok else 1)
