#!/usr/bin/env python3
"""Scans the lab's Solr servers (at once) with apps.solr-pki and checks:
9.6.1 reports CVE-2024-45216 (collections listed through
:/admin/info/key with a PKI header), 9.7.0 nothing. Pass yawast's path as
the first argument, or have it on PATH."""
import json, os, shutil, subprocess, sys, tempfile, time, urllib.error, urllib.request

RULE = "app.solr.cve-2024-45216"
TARGETS = [("9.6.1", "http://127.0.0.1:10171/solr/", True), ("9.7.0", "http://127.0.0.1:10172/solr/", False)]

yawast = sys.argv[1] if len(sys.argv) > 1 else shutil.which("yawast")
if not yawast:
    raise SystemExit("yawast not found (pass its path)")


def up(url):
    try:
        urllib.request.urlopen(url + "admin/info/system", timeout=10)
    except urllib.error.HTTPError as e:
        return e.code == 401  # up, with its security.json in place
    except OSError:
        return False
    return False


for _ in range(60):
    if all(up(u) for _, u, _ in TARGETS):
        break
    time.sleep(2)

d = tempfile.mkdtemp()
procs = []
for name, url, vulnerable in TARGETS:
    out = os.path.join(d, "".join(c if c.isalnum() else "_" for c in name) + ".json")
    p = subprocess.Popen([yawast, "scan", url, "--checks", "recon.root,apps.solr-pki", "--format", "json", "--output", out],
                         stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    procs.append((name, vulnerable, p, out))
ok = True
for name, vulnerable, p, out in procs:
    p.wait()
    got = sorted({f["rule_id"] for f in json.load(open(out))["findings"] if f["rule_id"] == RULE})
    good = got == ([RULE] if vulnerable else [])
    ok = ok and good
    print(f"{name}: {got or 'nothing'}{'' if good else '   <-- UNEXPECTED'}")
shutil.rmtree(d)
raise SystemExit(0 if ok else 1)
