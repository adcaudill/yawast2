#!/usr/bin/env python3
"""Scans the lab's PHP servers (at once) with apps.php-cgi and checks:
PHP 5.4.1 as CGI reports CVE-2012-1823 (?-s showed index.php's source);
PHP 7.4 under mod_php reports nothing, whether its version rules the check
out or it runs (named exactly). Pass yawast's path as the first argument,
or have it on PATH."""
import json, os, shutil, subprocess, sys, tempfile, time, urllib.request

RULE = "app.php.cve-2012-1823"
SCANS = [("PHP 5.4.1, CGI", "http://127.0.0.1:9861/index.php", "apps.php*", True),
         ("PHP 7.4, mod_php", "http://127.0.0.1:9862/index.php", "apps.php*", False),
         ("PHP 7.4, mod_php, check named", "http://127.0.0.1:9862/index.php", "apps.php-cgi", False)]

yawast = sys.argv[1] if len(sys.argv) > 1 else shutil.which("yawast")
if not yawast:
    raise SystemExit("yawast not found (pass its path)")


def up(url):
    try:
        with urllib.request.urlopen(url, timeout=10) as r:
            return r.status == 200
    except OSError:
        return False


for _ in range(30):
    if all(up(u) for _, u, _, _ in SCANS):
        break
    time.sleep(2)

d = tempfile.mkdtemp()
procs = []
for name, url, check, vulnerable in SCANS:
    out = os.path.join(d, "".join(c if c.isalnum() else "_" for c in name) + ".json")
    p = subprocess.Popen([yawast, "scan", url, "--checks", "recon.root,discovery.crawl," + check, "--format", "json", "--output", out],
                         stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    procs.append((name, vulnerable, p, out))
ok = True
for name, vulnerable, p, out in procs:
    p.wait()
    rep = json.load(open(out))
    got = sorted({f["rule_id"] for f in rep["findings"] if f["rule_id"] == RULE})
    good = got == ([RULE] if vulnerable else [])
    ok = ok and good
    print(f"{name}: {got or 'nothing'}{'' if good else '   <-- UNEXPECTED'}")
shutil.rmtree(d)
raise SystemExit(0 if ok else 1)
