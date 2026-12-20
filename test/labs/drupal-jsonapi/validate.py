#!/usr/bin/env python3
"""Scans the lab's four Drupal sites on PostgreSQL (at once) with
apps.drupal-jsonapi and checks: 11.3.9 reports CVE-2026-9082 (a JSON:API
filter value's key in PDO's error) and CVE-2026-154269 (a filter path
through a meta property taken), 11.3.10 and 11.4.14 CVE-2026-154269,
11.4.15 nothing. It waits for install.php. Pass yawast's path as the first argument, or have it on PATH."""
import json, os, shutil, ssl, subprocess, sys, tempfile, time, urllib.error, urllib.request

WAIT = 900
WATCH = {"app.drupal.cve-2026-9082", "app.drupal.cve-2026-154269"}
CHECKS = "recon.root,apps.drupal-jsonapi"
ARGS = []
TARGETS = [  # name, URL, checks, scan arguments, findings expected: (rule, text in the payload or @parameter)
    ("Drupal 11.3.9", "http://127.0.0.1:10931/", CHECKS, ARGS,
     [("app.drupal.cve-2026-9082", "filter[yw]"), ("app.drupal.cve-2026-154269", ".meta.")]),
    ("Drupal 11.3.10", "http://127.0.0.1:10932/", CHECKS, ARGS, [("app.drupal.cve-2026-154269", ".meta.")]),
    ("Drupal 11.4.14 (CVE-2026-154269)", "http://127.0.0.1:10943/", CHECKS, ARGS, [("app.drupal.cve-2026-154269", ".meta.")]),
    ("Drupal 11.4.15", "http://127.0.0.1:10944/", CHECKS, ARGS, []),
]

yawast = sys.argv[1] if len(sys.argv) > 1 else shutil.which("yawast")
if not yawast:
    raise SystemExit("yawast not found (pass its path)")
insecure = ssl.create_default_context()
insecure.check_hostname, insecure.verify_mode = False, ssl.CERT_NONE


def up(url):
    try:
        with urllib.request.urlopen(url + "jsonapi/node/article", timeout=10) as r:
            return True
    except OSError:
        return False


for _ in range(WAIT // 5):
    if all(up(t[1]) for t in TARGETS):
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
