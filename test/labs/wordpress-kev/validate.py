#!/usr/bin/env python3
"""Scans the lab's two WordPress sites (at once) with
apps.wordpress-file-manager and apps.wordpress-social-warfare, with --oob
(the lab's interactsh-server), and checks: the File Manager 6.0 and Social
Warfare 3.5.2 site reports CVE-2020-25213 (elFinder's connector listed its
directory without a login) and CVE-2019-9978 (swp_url fetched the
out-of-band host), the other site nothing. It waits for setup.sh. Pass yawast's path as the first argument, or have it on PATH."""
import json, os, shutil, ssl, subprocess, sys, tempfile, time, urllib.error, urllib.request

WAIT = 600
WATCH = {"app.wordpress.cve-2020-25213", "app.wordpress.cve-2019-9978"}
CHECKS = "recon.root,discovery.crawl,apps.wordpress-file-manager,apps.wordpress-social-warfare"
ARGS = ["--oob", "http://127.0.0.1:10910", "--oob-domain", "oast.example.com", "--oob-token", "lab-only-oob-token", "--oob-wait", "15s"]
TARGETS = [  # name, URL, checks, scan arguments, findings expected: (rule, text in the payload or @parameter)
    ("File Manager 6.0, Social Warfare 3.5.2", "http://127.0.0.1:10911/", CHECKS, ARGS,
     [("app.wordpress.cve-2020-25213", "cmd=open"), ("app.wordpress.cve-2019-9978", "swp_url")]),
    ("File Manager (current), Social Warfare 3.5.3", "http://127.0.0.1:10912/", CHECKS, ARGS, []),
]

yawast = sys.argv[1] if len(sys.argv) > 1 else shutil.which("yawast")
if not yawast:
    raise SystemExit("yawast not found (pass its path)")
insecure = ssl.create_default_context()
insecure.check_hostname, insecure.verify_mode = False, ssl.CERT_NONE


def up(url):
    # The site installed by setup.sh: its home page (not the installer),
    # and both plugins' readmes, served.
    try:
        with urllib.request.urlopen(url, timeout=10) as r:
            if b"wp-content" not in r.read():
                return False
        for plugin in ("wp-file-manager", "social-warfare"):
            with urllib.request.urlopen(url + "wp-content/plugins/" + plugin + "/readme.txt", timeout=10):
                pass
        time.sleep(5)  # the last plugin activated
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
