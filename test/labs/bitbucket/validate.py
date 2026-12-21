#!/usr/bin/env python3
"""Starts the lab's Bitbucket servers, sets them up (setup.py: Atlassian's
timebomb license and a public repository), scans each with
apps.bitbucket, and checks: 8.0.2 reports CVE-2022-36804 (firm: the
archive's prefix added --exec=sleep n to git archive, and the answer was
delayed as asked) and CVE-2026-21589 (certain: WEB-INF/urlrewrite.xml
through a web resource's '..::' path); 8.0.3 CVE-2026-21589 only; 9.4.28
nothing (anonymous users can't list its repositories, and it's fixed). Pass yawast's path as the first
argument, or have it on PATH."""
import json, os, shutil, subprocess, sys, tempfile, time, urllib.error, urllib.request

HERE = os.path.dirname(os.path.abspath(__file__))
COMPOSE = ["docker", "compose", "-f", os.path.join(HERE, "compose.yaml")]
A, W = "app.bitbucket.cve-2022-36804", "app.bitbucket.cve-2026-21589"
TARGETS = [("bitbucket-802", "http://127.0.0.1:10986", {A: "firm", W: "certain"}),
           ("bitbucket-803", "http://127.0.0.1:10987", {W: "certain"}),
           ("bitbucket-9428", "http://127.0.0.1:10993", {})]

yawast = sys.argv[1] if len(sys.argv) > 1 else shutil.which("yawast")
if not yawast:
    raise SystemExit("yawast not found (pass its path)")


def started(url):
    try:
        with urllib.request.urlopen(url + "/status", timeout=10) as r:
            return json.load(r).get("state") in ("FIRST_RUN", "RUNNING")
    except (OSError, ValueError):
        return False


subprocess.run(COMPOSE + ["up", "-d"], capture_output=True, check=True)
for _ in range(90):  # a few minutes to start
    if all(started(u) for _, u, _ in TARGETS):
        break
    time.sleep(10)
subprocess.run([sys.executable, os.path.join(HERE, "setup.py")] + [u for _, u, _ in TARGETS], check=True)

ok = True
d = tempfile.mkdtemp()
for service, url, want in TARGETS:
    out = os.path.join(d, service + ".json")
    subprocess.run([yawast, "scan", url + "/", "--checks", "recon.root,apps.bitbucket", "--format", "json", "--output", out],
                   stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    got = {f["rule_id"]: f["confidence"] for f in json.load(open(out))["findings"] if f["rule_id"].startswith("app.bitbucket.")}
    good = got == want
    ok = ok and good
    print(f"{service}: {got or 'nothing'}{'' if good else '   <-- UNEXPECTED'}")
shutil.rmtree(d)
raise SystemExit(0 if ok else 1)
