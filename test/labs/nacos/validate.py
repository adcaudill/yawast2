#!/usr/bin/env python3
"""Scans the lab's Nacos servers (at once) with apps.nacos and checks:
1.4.0 with authentication on reports CVE-2021-29441 (the role list served
only with User-Agent: Nacos-Server); 1.4.1 with it on, nothing; 1.4.0 with
it off, Nacos without authentication; and both 1.4.0s CVE-2021-29442 (the
Derby console's SELECT, whatever the setting). Pass yawast's path as the
first argument, or have it on PATH."""
import json, os, shutil, subprocess, sys, tempfile, time, urllib.request

DERBY = "app.nacos.cve-2021-29442"  # 1.4.0 whatever the authentication setting
TARGETS = [("1.4.0, authentication on", "http://127.0.0.1:9921/nacos/", {"app.nacos.cve-2021-29441", DERBY}),
           ("1.4.1, authentication on", "http://127.0.0.1:9922/nacos/", set()),
           ("1.4.0, authentication off", "http://127.0.0.1:9923/nacos/", {"app.nacos.unauthenticated", DERBY})]

yawast = sys.argv[1] if len(sys.argv) > 1 else shutil.which("yawast")
if not yawast:
    raise SystemExit("yawast not found (pass its path)")


def up(url):
    try:
        with urllib.request.urlopen(url, timeout=10) as r:
            return r.status == 200
    except OSError:
        return False


for _ in range(90):  # Nacos takes a while to start
    if all(up(u) for _, u, _ in TARGETS):
        break
    time.sleep(2)
time.sleep(3)

d = tempfile.mkdtemp()
procs = []
for name, url, want in TARGETS:
    out = os.path.join(d, "".join(c if c.isalnum() else "_" for c in name) + ".json")
    p = subprocess.Popen([yawast, "scan", url, "--checks", "recon.root,apps.nacos", "--format", "json", "--output", out],
                         stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    procs.append((name, want, p, out))
ok = True
for name, want, p, out in procs:
    p.wait()
    got = {f["rule_id"] for f in json.load(open(out))["findings"] if f["rule_id"].startswith("app.nacos")}
    good = got == want
    ok = ok and good
    print(f"{name}: {sorted(got) or 'nothing'}{'' if good else f'   <-- want {sorted(want) or 'nothing'}'}")
shutil.rmtree(d)
raise SystemExit(0 if ok else 1)
