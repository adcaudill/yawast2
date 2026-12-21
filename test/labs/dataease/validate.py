#!/usr/bin/env python3
"""Scans the lab's DataEase servers (at once) with apps.dataease and
checks: 2.10.3 (under /dataease) reports CVE-2024-56511 (the API through
/geo/../, certain) and CVE-2025-49001 (a token signed with a random secret
reached the controller, firm), 2.10.7 CVE-2025-49001; both
CVE-2025-32966 (through that token, the datasource check ran an H2 URL's
INIT, certain); 2.10.8 CVE-2025-49001 only (it refuses the URL), 2.10.11
nothing. Pass yawast's path as the first argument, or have it on PATH."""
import json, os, shutil, subprocess, sys, tempfile, time, urllib.error, urllib.request

GEO, JWT, H2 = "app.dataease.cve-2024-56511", "app.dataease.cve-2025-49001", "app.dataease.cve-2025-32966"
TARGETS = [
    ("2.10.3", "http://127.0.0.1:10151/dataease/", {GEO: "certain", JWT: "firm", H2: "certain"}),
    ("2.10.7", "http://127.0.0.1:10152/", {JWT: "firm", H2: "certain"}),
    ("2.10.8", "http://127.0.0.1:10824/", {JWT: "firm"}),
    ("2.10.11", "http://127.0.0.1:10153/", {}),
]

yawast = sys.argv[1] if len(sys.argv) > 1 else shutil.which("yawast")
if not yawast:
    raise SystemExit("yawast not found (pass its path)")


def up(url):
    try:
        urllib.request.urlopen(url + "de2api/user/info", timeout=10)
    except urllib.error.HTTPError as e:
        return e.code in (401, 500)  # the token filter answers
    except OSError:
        return False
    return False


for _ in range(120):  # DataEase takes a couple of minutes to start
    if all(up(u) for _, u, _ in TARGETS):
        break
    time.sleep(4)
else:
    raise SystemExit("not every DataEase server is up")

d = tempfile.mkdtemp()
procs = []
for name, url, want in TARGETS:
    out = os.path.join(d, name + ".json")
    args = [yawast, "scan", url, "--checks", "recon.root,apps.dataease", "--format", "json", "--output", out]
    procs.append((name, want, subprocess.Popen(args, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL), out))
ok = True
for name, want, p, out in procs:
    p.wait()
    got = {f["rule_id"]: f["confidence"] for f in json.load(open(out))["findings"] if f["rule_id"].startswith("app.dataease")}
    good = got == want
    ok = ok and good
    print(f"{name}: {got or 'nothing'}" + ("" if good else f"   <-- want {want or 'nothing'}"))
shutil.rmtree(d)
raise SystemExit(0 if ok else 1)
