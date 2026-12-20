#!/usr/bin/env python3
"""Starts the lab's Liferay servers one at a time (together they don't fit
in Docker's default VM), scans each with apps.liferay, and checks:
7.4.3.18 reports CVE-2024-25608 (forward_jsp.jsp redirected past
escapeRedirect with a U+FFFD), CVE-2025-4388 (icon.jsp's iconURL
reflected) and CVE-2025-4576 (the blogs cover caption's coverImageURL
reflected); 7.4.3.19 the two reflections; 7.4.3.132 CVE-2025-4576 only
(there's no fixed Community Edition build). Pass yawast's path as the
first argument, or have it on PATH."""
import json, os, shutil, subprocess, sys, tempfile, time, urllib.request

HERE = os.path.dirname(os.path.abspath(__file__))
COMPOSE = ["docker", "compose", "-f", os.path.join(HERE, "compose.yaml")]
REDIRECT, ICON, BLOGS = "app.liferay.cve-2024-25608", "app.liferay.cve-2025-4388", "app.liferay.cve-2025-4576"
TARGETS = [  # service, URL, findings
    ("liferay-74318", "http://127.0.0.1:10959/", [REDIRECT, ICON, BLOGS]),
    ("liferay-74319", "http://127.0.0.1:10960/", [ICON, BLOGS]),
    ("liferay-743132", "http://127.0.0.1:10961/", [BLOGS]),
]

yawast = sys.argv[1] if len(sys.argv) > 1 else shutil.which("yawast")
if not yawast:
    raise SystemExit("yawast not found (pass its path)")


def up(url):
    try:
        with urllib.request.urlopen(url, timeout=10) as r:
            return r.status == 200
    except OSError:
        return False


def running(service):
    out = subprocess.run(COMPOSE + ["ps", "-a", "--format", "{{.State}}", service], capture_output=True, text=True).stdout
    return out.strip() == "running"


ok = True
d = tempfile.mkdtemp()
subprocess.run(COMPOSE + ["stop"], capture_output=True)
for service, url, want in TARGETS:
    subprocess.run(COMPOSE + ["up", "-d", service], capture_output=True, check=True)
    for _ in range(120):  # Liferay takes a few minutes to start
        if up(url) or not running(service):
            break
        time.sleep(10)
    if not up(url):
        print(f"{service}: didn't start")
        ok = False
        subprocess.run(COMPOSE + ["stop", service], capture_output=True)
        continue
    out = os.path.join(d, service + ".json")
    subprocess.run([yawast, "scan", url, "--checks", "recon.root,apps.liferay", "--format", "json", "--output", out],
                   stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    got = sorted(f["rule_id"] for f in json.load(open(out))["findings"] if f["rule_id"].startswith("app.liferay."))
    good = got == sorted(want)
    ok = ok and good
    print(f"{service}: {got or 'nothing'}{'' if good else '   <-- UNEXPECTED'}")
    subprocess.run(COMPOSE + ["stop", service], capture_output=True)
shutil.rmtree(d)
raise SystemExit(0 if ok else 1)
