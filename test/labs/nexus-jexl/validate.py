#!/usr/bin/env python3
"""Scans the lab's two Nexus servers (at once) with apps.nexus-jexl and
checks: 3.14.0 reports CVE-2019-7238 (the content selector preview, without
credentials, follows a JEXL expression that reaches java.lang.Thread),
3.15.0 nothing. It waits for setup.sh's component first. Pass yawast's path as the first argument, or have it on PATH."""
import json, os, shutil, ssl, subprocess, sys, tempfile, time, urllib.error, urllib.request

WAIT = 900
WATCH = {"app.nexus.cve-2019-7238"}
CHECKS = "recon.root,apps.nexus-jexl"
ARGS = []
TARGETS = [  # name, URL, checks, scan arguments, findings expected: (rule, text in the payload or @parameter)
    ("Nexus 3.14.0 (CVE-2019-7238)", "http://127.0.0.1:10860/", CHECKS, ARGS, [("app.nexus.cve-2019-7238", "java.lang.Thread")]),
    ("Nexus 3.15.0", "http://127.0.0.1:10861/", CHECKS, ARGS, []),
]

yawast = sys.argv[1] if len(sys.argv) > 1 else shutil.which("yawast")
if not yawast:
    raise SystemExit("yawast not found (pass its path)")
insecure = ssl.create_default_context()
insecure.check_hostname, insecure.verify_mode = False, ssl.CERT_NONE


def up(url):
    try:
        with urllib.request.urlopen(url, timeout=10, context=insecure):
            return True
    except urllib.error.HTTPError as e:
        return e.code < 500  # 5xx while it starts
    except OSError:
        return False


for _ in range(WAIT // 5):
    if all(up(t[1]) for t in TARGETS):
        break
    time.sleep(5)

# setup.sh's component, listed (anonymous reads are on as Nexus ships).
for _ in range(WAIT // 5):
    try:
        ok = all(json.load(urllib.request.urlopen(t[1] + "service/rest/v1/components?repository=maven-releases", timeout=10)).get("items")
                 for t in TARGETS)
    except (OSError, ValueError):
        ok = False
    if ok:
        break
    time.sleep(5)

d = tempfile.mkdtemp()
procs = []
for name, url, checks, args, want in TARGETS:
    if not up(url):
        print(f"{name}: not up, skipped")
        continue
    out = os.path.join(d, "".join(c if c.isalnum() else "_" for c in name) + ".json")
    p = subprocess.Popen([yawast, "scan", url, "--checks", checks, *args, "--format", "json", "--output", out],
                         stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    procs.append((name, want, p, out))
ok = True
for name, want, p, out in procs:
    p.wait()
    found = [(f["rule_id"], ((f.get("evidence") or {}).get("payload") or "") + " @" + (f["location"].get("parameter") or ""))
             for f in json.load(open(out))["findings"]
             if f["rule_id"] in WATCH]
    good = all(any(r == rule and (sub is None or sub in pl) for r, pl in found) for rule, sub in want) and \
        all(any(r == rule and (sub is None or sub in pl) for rule, sub in want) for r, pl in found)
    ok = ok and good
    shown = sorted({f"{r} ({pl[:40]})" for r, pl in found})
    print(f"{name}: {shown or 'nothing'}{'' if good else '   <-- UNEXPECTED'}")
shutil.rmtree(d)
raise SystemExit(0 if ok else 1)
