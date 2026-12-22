#!/usr/bin/env python3
"""Sets each console up (a local account, nothing sent to Ubiquiti), scans it
with yawast, and compares the findings: the affected release has the sign-in
bypass and the command injection, and the fixed one neither. YAWAST names the
program to use (else it's built from this repository)."""
import json, os, pathlib, ssl, subprocess, tempfile, time, urllib.error, urllib.request

ROOT = pathlib.Path(__file__).resolve().parents[3]
TLS = ssl._create_unverified_context()
SETUP = {"name": "lab", "username": "labadmin", "password": "Lab-Passw0rd-1", "country": 840, "timezone": "Etc/UTC", "sendDiagnostics": "none"}
RULES = {"app.unifi-os.cve-2026-34908", "app.unifi-os.cve-2026-34910"}
PAGE = "/proxy/users/api/v2/ucs/update/latest_package"


def ask(url, body=None):
    req = urllib.request.Request(url, json.dumps(body).encode() if body else None, {"Content-Type": "application/json"})
    try:
        with urllib.request.urlopen(req, timeout=60, context=TLS) as r:
            return r.status
    except urllib.error.HTTPError as e:
        return e.code
    except OSError:
        return 0


def set_up(url):
    """A page inside is refused (401) once the console is set up. The setup
    waits for the Network application, which starts last."""
    end = time.time() + 240
    while time.time() < end:
        if ask(url + PAGE) == 401:
            return True
        ask(url + "/api/setup", SETUP)
        time.sleep(3)
    return False


bad = 0
with tempfile.TemporaryDirectory() as tmp:
    yawast = os.environ.get("YAWAST")
    if not yawast:
        yawast = tmp + "/yawast"
        subprocess.run(["go", "build", "-o", yawast, "./cmd/yawast"], cwd=ROOT, check=True)
    for name, port, want in (("5.0.6", 11070, RULES), ("5.0.8", 11071, set())):
        url = f"https://127.0.0.1:{port}"
        if not set_up(url):
            print(f"{name}: not set up   <-- UNEXPECTED")
            bad += 1
            continue
        out = tmp + "/out.json"
        subprocess.run([yawast, "scan", url + "/", "--checks", "recon.root,apps.unifi-os", "--level", "safe", "--format", "json",
                        "--output", out], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        with open(out) as f:
            got = {x["rule_id"] for x in json.load(f)["findings"]} & RULES
        bad += got != want
        print(f"{name}: {', '.join(sorted(got)) or 'nothing'}" + ("" if got == want else "   <-- UNEXPECTED"))
raise SystemExit(1 if bad else 0)
