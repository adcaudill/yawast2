#!/usr/bin/env python3
"""Scans the lab's Spring Security OAuth servers (at once, with basic
authentication admin / admin) with inject.ssti and checks: CVE-2016-4977 on
2.0.8 (the error page evaluates ${...} in response_type, and redirect_uri)
is found, certain; 2.0.10 nothing. Pass yawast's path as the first
argument, or have it on PATH."""
import json, os, shutil, subprocess, sys, tempfile, time, urllib.error, urllib.request

AUTHZ = "oauth/authorize?response_type=code&client_id=acme&scope=openid&redirect_uri=http://test"
TARGETS = [  # name, URL, expected inject.ssti parameters
    ("2.0.8", "http://127.0.0.1:10301/" + AUTHZ, {"response_type", "redirect_uri"}),
    ("2.0.10", "http://127.0.0.1:10302/" + AUTHZ, set()),
]

yawast = sys.argv[1] if len(sys.argv) > 1 else shutil.which("yawast")
if not yawast:
    raise SystemExit("yawast not found (pass its path)")


def up(url):
    try:
        urllib.request.urlopen(url, timeout=10)
    except urllib.error.HTTPError as e:
        return e.code == 401  # up, asking for its credentials
    except OSError:
        return False


for _ in range(90):  # Spring Boot starts
    if all(up(u) for _, u, _ in TARGETS):
        break
    time.sleep(2)
else:
    raise SystemExit("not every server is up")

d = tempfile.mkdtemp()
procs = []
for name, url, want in TARGETS:
    out = os.path.join(d, "".join(c if c.isalnum() else "_" for c in name) + ".json")
    p = subprocess.Popen([yawast, "scan", url, "-H", "Authorization: Basic YWRtaW46YWRtaW4=", "--checks", "recon.root,inject.ssti", "--format", "json", "--output", out],
                         stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    procs.append((name, want, p, out))
ok = True
for name, want, p, out in procs:
    p.wait()
    fs = [f for f in json.load(open(out))["findings"] if f["rule_id"] == "inject.ssti"]
    got = {f["location"].get("parameter") for f in fs}
    good = got == want and all(f["confidence"] == "certain" for f in fs)
    ok = ok and good
    print(f"{name}: {sorted(got) or 'nothing'}" + ("" if good else f"   <-- want {sorted(want) or 'nothing'}"))
shutil.rmtree(d)
raise SystemExit(0 if ok else 1)
