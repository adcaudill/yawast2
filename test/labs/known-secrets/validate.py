#!/usr/bin/env python3
"""Scans the lab's Express, Laravel, and Rails apps (at once) with
http.known-secrets and checks each app signed with a known secret reports
it, naming the key, and each with a random secret reports nothing. Pass
yawast's path as the first argument, or have it on PATH."""
import json, os, shutil, subprocess, sys, tempfile, time, urllib.request

TARGETS = [  # name, URL, rule, key
    ("Express, keyboard cat", "http://127.0.0.1:9821/", "http.express.known-secret", "keyboard cat"),
    ("Express, random", "http://127.0.0.1:9822/", None, None),
    ("Laravel, Firefly III's key", "http://127.0.0.1:9823/", "http.laravel.known-key", "SomeRandomStringOf32CharsExactly"),
    ("Laravel, random", "http://127.0.0.1:9824/", None, None),
    ("Rails, Chatwoot's key", "http://127.0.0.1:9825/", "http.rails.known-secret", "replace_with_lengthy_secure_hex"),
    ("Rails, random", "http://127.0.0.1:9826/", None, None),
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


for _ in range(90):
    if all(up(u) for _, u, _, _ in TARGETS):
        break
    time.sleep(2)

d = tempfile.mkdtemp()
procs = []
for name, url, rule, key in TARGETS:
    out = os.path.join(d, "".join(c if c.isalnum() else "_" for c in name) + ".json")
    p = subprocess.Popen([yawast, "scan", url, "--checks", "recon.root,discovery.crawl,http.known-secrets", "--format", "json",
                          "--output", out], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    procs.append((name, rule, key, p, out))
ok = True
for name, rule, key, p, out in procs:
    p.wait()
    rep = json.load(open(out))
    got = sorted((f["rule_id"], f["evidence"]["data"]["key"]) for f in rep["findings"] if f["rule_id"].endswith(("known-secret", "known-key")))
    want = [(rule, key)] if rule else []
    good = got == want
    ok = ok and good
    print(f"{name}: {got or 'nothing'}{'' if good else f'   <-- want {want or 'nothing'}'}")
shutil.rmtree(d)
raise SystemExit(0 if ok else 1)
