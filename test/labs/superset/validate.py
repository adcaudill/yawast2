#!/usr/bin/env python3
"""Scans the lab's Superset servers and Flask apps (at once) with
http.flask-session and checks: Superset 2.0.1 (its default key) and 4.1.1
(a key from its documentation) report CVE-2023-27524, naming the key;
2.1.0 with a random key nothing; the Flask app signing with "secret" the
generic finding; the one with a random key nothing. Pass yawast's path as
the first argument, or have it on PATH."""
import json, os, shutil, subprocess, sys, tempfile, time, urllib.request

SUPERSET, FLASK = "app.superset.cve-2023-27524", "http.flask.weak-secret"
TARGETS = [  # name, URL, expected rule, expected key
    ("Superset 2.0.1, default key", "http://127.0.0.1:9811/", SUPERSET, "CHANGE_ME_TO_A_COMPLEX_RANDOM_SECRET"),
    ("Superset 2.1.0, random key", "http://127.0.0.1:9812/", None, None),
    ("Superset 4.1.1, documented key", "http://127.0.0.1:9813/", SUPERSET, "YOUR_OWN_RANDOM_GENERATED_SECRET_KEY"),
    ("Flask, \"secret\"", "http://127.0.0.1:9814/", FLASK, "secret"),
    ("Flask, random key", "http://127.0.0.1:9815/", None, None),
]

yawast = sys.argv[1] if len(sys.argv) > 1 else shutil.which("yawast")
if not yawast:
    raise SystemExit("yawast not found (pass its path)")


def up(url):
    try:
        with urllib.request.urlopen(url, timeout=10) as r:
            return r.status == 200
    except OSError:
        return False


for _ in range(120):  # Superset migrates its database on first start
    if all(up(u + ("login/" if "Superset" in n else "")) for n, u, _, _ in TARGETS):
        break
    time.sleep(3)

d = tempfile.mkdtemp()
procs = []
for name, url, rule, key in TARGETS:
    out = os.path.join(d, "".join(c if c.isalnum() else "_" for c in name) + ".json")
    p = subprocess.Popen([yawast, "scan", url, "--checks", "recon.root,http.flask*", "--format", "json", "--output", out],
                         stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    procs.append((name, rule, key, p, out))
ok = True
for name, rule, key, p, out in procs:
    p.wait()
    rep = json.load(open(out))
    got = [(f["rule_id"], f["confidence"], f["evidence"]["data"].get("key")) for f in rep["findings"]
           if f["rule_id"] in (SUPERSET, FLASK)]
    want = [(rule, "certain", key)] if rule else []
    good = got == want
    ok = ok and good
    print(f"{name}: {got or 'nothing'}{'' if good else f'   <-- want {want or 'nothing'}'}")
shutil.rmtree(d)
raise SystemExit(0 if ok else 1)
