#!/usr/bin/env python3
"""Scans the lab's Password Manager Pro builds (https, self-signed) with
apps.manageengine-xmlrpc and checks: 12100 reports CVE-2022-35405
(certain: /xmlrpc passed a junk serializable parameter to Java
deserialization); 12101 nothing. Pass yawast's path as the first
argument, or have it on PATH."""
import json, os, shutil, ssl, subprocess, sys, tempfile, time, urllib.request

TARGETS = [("12100", "https://127.0.0.1:11002/", {"app.manageengine.cve-2022-35405": "certain"}),
           ("12101", "https://127.0.0.1:11003/", {})]

yawast = sys.argv[1] if len(sys.argv) > 1 else shutil.which("yawast")
if not yawast:
    raise SystemExit("yawast not found (pass its path)")
insecure = ssl.create_default_context()
insecure.check_hostname, insecure.verify_mode = False, ssl.CERT_NONE


def up(url):
    try:
        with urllib.request.urlopen(url, timeout=10, context=insecure) as r:
            return b"Password Manager Pro" in r.read()
    except OSError:
        return False


for _ in range(80):  # its first start sets up the bundled database: several minutes
    if all(up(u) for _, u, _ in TARGETS):
        break
    time.sleep(15)

d = tempfile.mkdtemp()
ok = True
for name, url, want in TARGETS:
    out = os.path.join(d, name + ".json")
    subprocess.run([yawast, "scan", url, "--checks", "recon.root,apps.manageengine-xmlrpc", "--format", "json", "--output", out],
                   stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    got = {f["rule_id"]: f["confidence"] for f in json.load(open(out))["findings"] if f["rule_id"].startswith("app.manageengine.")}
    good = got == want
    ok = ok and good
    print(f"build {name}: {got or 'nothing'}{'' if good else '   <-- UNEXPECTED'}")
shutil.rmtree(d)
raise SystemExit(0 if ok else 1)
