#!/usr/bin/env python3
"""Starts the lab's PostgreSQL, then each Artifactory in turn (two fit in
Docker's default VM beside other labs, three may not), scans each with
apps.artifactory, and checks: 7.133.10 reports CVE-2026-42018 (an
anonymous token from /access/api/v1/aws/token/, where the bare path is
refused; certain), CVE-2026-42016 and CVE-2026-82329 (firm, from the
version read with that token); 7.133.27 CVE-2026-42018 and
CVE-2026-82329; 7.133.29 nothing (both paths refused). Pass yawast's path
as the first argument, or have it on PATH."""
import json, os, re, shutil, subprocess, sys, tempfile, time, urllib.request

HERE = os.path.dirname(os.path.abspath(__file__))
COMPOSE = ["docker", "compose", "-f", os.path.join(HERE, "compose.yaml")]
ANON, SCOPE, JOIN = "app.artifactory.cve-2026-42018", "app.artifactory.cve-2026-42016", "app.artifactory.cve-2026-82329"
TARGETS = [  # service, URL, findings
    ("artifactory-713310", "http://127.0.0.1:10962/", [ANON, SCOPE, JOIN]),
    ("artifactory-713327", "http://127.0.0.1:10963/", [ANON, JOIN]),
    ("artifactory-713329", "http://127.0.0.1:10964/", []),
]

yawast = sys.argv[1] if len(sys.argv) > 1 else shutil.which("yawast")
if not yawast:
    raise SystemExit("yawast not found (pass its path)")


def up(url):
    try:
        with urllib.request.urlopen(url + "artifactory/api/system/ping", timeout=10) as r:
            return r.status == 200
    except OSError:
        return False


def running(service):
    out = subprocess.run(COMPOSE + ["ps", "-a", "--format", "{{.State}}", service], capture_output=True, text=True).stdout
    return out.strip() == "running"


ok = True
d = tempfile.mkdtemp()
subprocess.run(COMPOSE + ["up", "-d", "postgres"], capture_output=True, check=True)
for service, url, want in TARGETS:
    subprocess.run(COMPOSE + ["up", "-d", service], capture_output=True, check=True)
    for _ in range(90):  # a few minutes to start
        if up(url) or not running(service):
            break
        time.sleep(10)
    if not up(url):
        print(f"{service}: didn't start")
        ok = False
        subprocess.run(COMPOSE + ["stop", service], capture_output=True)
        continue
    out = os.path.join(d, service + ".json")
    subprocess.run([yawast, "scan", url, "--checks", "recon.root,apps.artifactory", "--format", "json", "--output", out],
                   stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    findings = [f for f in json.load(open(out))["findings"] if f["rule_id"].startswith("app.artifactory.")]
    got = sorted(f["rule_id"] for f in findings)
    good = got == sorted(want)
    # A JWT's characters, from its "eyJ": more than the 16 shown is a leak.
    if any(len(m) > 16 for f in findings for m in re.findall(r"eyJ[A-Za-z0-9_.-]*", json.dumps(f, ensure_ascii=False))):
        print(f"{service}: a whole token is in the report")
        good = False
    ok = ok and good
    print(f"{service}: {got or 'nothing'}{'' if good else '   <-- UNEXPECTED'}")
    subprocess.run(COMPOSE + ["stop", service], capture_output=True)
shutil.rmtree(d)
raise SystemExit(0 if ok else 1)
