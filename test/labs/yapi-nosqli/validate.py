#!/usr/bin/env python3
"""Scans the lab's YApis from their roots (at once) with the generic
inject.nosqli, at intrusive (the open API's update is a JSON POST), and
checks: 1.10.2 reports the token lookup's injection ($ne answered unlike
$eq), 1.12.0 nothing. discovery.product-endpoints gives the request. Pass
yawast's path as the first argument, or have it on PATH."""
import json, os, shutil, ssl, subprocess, sys, tempfile, time, urllib.error, urllib.request

WAIT = 600
WATCH = {"inject.nosqli"}
CHECKS = "recon.root,discovery.crawl,discovery.product-endpoints,inject.nosqli"
TARGETS = [  # name, URL, checks, scan arguments, findings expected: (rule, text in the payload or @parameter)
    ("YApi 1.10.2", "http://127.0.0.1:10371/", CHECKS, ["--level", "intrusive"], [("inject.nosqli", "@token")]),
    ("YApi 1.12.0", "http://127.0.0.1:10372/", CHECKS, ["--level", "intrusive"], []),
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
    except urllib.error.HTTPError:
        return True  # answering, whatever the status
    except OSError:
        return False


for _ in range(WAIT // 5):
    if all(up(t[1]) for t in TARGETS):
        break
    time.sleep(5)

# YApi answers before its example project is loaded (the container installs
# the database, then runs initdb.js): wait for 1.10.2's token lookup to
# find it, as the injection does, so a scan doesn't start too early.
for _ in range(60):
    try:
        req = urllib.request.Request("http://127.0.0.1:10371/api/interface/up", data=b'{"id":-1,"token":{"$ne":"x"}}',
                                     headers={"Content-Type": "application/json"})
        with urllib.request.urlopen(req, timeout=10) as r:
            if json.load(r).get("errcode") == 400:
                break
    except (OSError, ValueError):
        pass
    time.sleep(5)
time.sleep(5)  # 1.12.0, started alongside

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
