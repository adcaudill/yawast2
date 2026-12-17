#!/usr/bin/env python3
"""Scans the lab's three Symfony apps (at once) with http.symfony-fragment
and checks: fragments on with Symfony Standard Edition's APP_SECRET reports
it (certain); a random secret, and fragments off, report nothing. Pass
yawast's path as the first argument, or have it on PATH."""
import json, os, shutil, subprocess, sys, tempfile, time, urllib.request

TARGETS = [("fragments on, known secret", "http://127.0.0.1:9831/", "ThisTokenIsNotSoSecretChangeIt"),
           ("fragments on, random secret", "http://127.0.0.1:9832/", None),
           ("fragments off, known secret", "http://127.0.0.1:9833/", None)]

yawast = sys.argv[1] if len(sys.argv) > 1 else shutil.which("yawast")
if not yawast:
    raise SystemExit("yawast not found (pass its path)")


def status(url):
    try:
        with urllib.request.urlopen(url, timeout=10) as r:
            return r.status
    except urllib.error.HTTPError as e:
        return e.code
    except OSError:
        return 0


for _ in range(60):
    if all(status(u + "_fragment") in (403, 404) for _, u, _ in TARGETS):
        break
    time.sleep(2)

d = tempfile.mkdtemp()
procs = []
for name, url, key in TARGETS:
    out = os.path.join(d, "".join(c if c.isalnum() else "_" for c in name) + ".json")
    p = subprocess.Popen([yawast, "scan", url, "--checks", "recon.root,http.symfony*", "--format", "json", "--output", out],
                         stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    procs.append((name, key, p, out))
ok = True
for name, key, p, out in procs:
    p.wait()
    rep = json.load(open(out))
    got = [(f["rule_id"], f["confidence"], f["evidence"]["data"]["key"]) for f in rep["findings"] if f["rule_id"] == "http.symfony.known-secret"]
    want = [("http.symfony.known-secret", "certain", key)] if key else []
    good = got == want
    ok = ok and good
    print(f"{name}: {got or 'nothing'}{'' if good else f'   <-- want {want or 'nothing'}'}")
shutil.rmtree(d)
raise SystemExit(0 if ok else 1)
