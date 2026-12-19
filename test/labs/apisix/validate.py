#!/usr/bin/env python3
"""Scans the lab's APISIX gateways (at once) with apps.apisix and checks:
the one with the default keys reports CVE-2020-13945 (the Admin API listed
the routes with the default admin key); the one with a key of its own
reports nothing; with the Admin API kept to 127.0.0.0/24 (as shipped),
2.12.0 reports CVE-2022-24112 (batch-requests listed the routes with
X-Real-IP: 127.0.0.1) and 2.12.1 nothing. Pass yawast's path as the first argument, or have it on
PATH."""
import json, os, shutil, subprocess, sys, tempfile, time, urllib.request

RULE, BATCH = "app.apisix.cve-2020-13945", "app.apisix.cve-2022-24112"
TARGETS = [("default keys", "http://127.0.0.1:9981/", [RULE]), ("its own key", "http://127.0.0.1:9982/", []),
           # The Admin API kept to 127.0.0.0/24, as shipped (CVE-2022-24112).
           ("2.12.0, local Admin API", "http://127.0.0.1:10722/", [BATCH]), ("2.12.1, local Admin API", "http://127.0.0.1:10723/", [])]

yawast = sys.argv[1] if len(sys.argv) > 1 else shutil.which("yawast")
if not yawast:
    raise SystemExit("yawast not found (pass its path)")


def up(url):
    try:
        urllib.request.urlopen(url + "apisix/admin/routes", timeout=10)
    except urllib.error.HTTPError as e:
        return e.code in (401, 403)
    except OSError:
        return False
    return False


for _ in range(60):
    if all(up(u) for _, u, _ in TARGETS):
        break
    time.sleep(2)

d = tempfile.mkdtemp()
procs = []
for name, url, want in TARGETS:
    out = os.path.join(d, "".join(c if c.isalnum() else "_" for c in name) + ".json")
    p = subprocess.Popen([yawast, "scan", url, "--checks", "recon.root,apps.apisix", "--format", "json", "--output", out],
                         stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    procs.append((name, want, p, out))
ok = True
for name, want, p, out in procs:
    p.wait()
    got = sorted({f["rule_id"] for f in json.load(open(out))["findings"] if f["rule_id"] in (RULE, BATCH)})
    good = got == want
    ok = ok and good
    print(f"{name}: {got or 'nothing'}{'' if good else '   <-- UNEXPECTED'}")
shutil.rmtree(d)
raise SystemExit(0 if ok else 1)
