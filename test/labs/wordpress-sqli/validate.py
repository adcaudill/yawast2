#!/usr/bin/env python3
"""Scans the lab's WordPress sites (one at a time: the probes are timed) and
checks: the vulnerable site reports Paid Memberships Pro's CVE-2023-23488
(code), LearnPress's CVE-2023-6567 (order_by) and WP Fastest Cache's
CVE-2023-6063 (the sign-in cookie); the LearnPress 4.2.7 site its
CVE-2024-8522 and CVE-2024-8529 (c_only_fields, c_fields); the fixed site
nothing. Pass yawast's path as the first argument, or have it on PATH."""
import json, os, shutil, ssl, subprocess, sys, tempfile, time, urllib.error, urllib.request

WAIT = 300
SERIAL = True
WATCH = {"inject.sqli", "app.wordpress.cve-2023-6063", "app.wordpress.cve-2024-1698", "app.wordpress.cve-2021-32790", "inject.path-traversal"}
CHECKS = ("recon.root,discovery.crawl,discovery.wp-rest,discovery.product-endpoints,discovery.params,inject.sqli,"
          "apps.wordpress-fastest-cache,apps.wordpress-notificationx,apps.woocommerce,inject.path-traversal")
ARGS = ["--level", "intrusive"]
TARGETS = [  # name, URL, checks, scan arguments, findings expected: (rule, text in the payload or @parameter)
    ("Vulnerable plugins", "http://127.0.0.1:10203/", CHECKS, ARGS,
     [("inject.sqli", "@code"), ("inject.sqli", "@order_by"), ("app.wordpress.cve-2023-6063", "@wordpress_logged_in_"),
      ("app.wordpress.cve-2024-1698", "SLEEP"), ("inject.sqli", "@sccp_id[]"), ("inject.sqli", "@question_id"),
      ("app.wordpress.cve-2021-32790", "taxonomy"), ("inject.path-traversal", "@eeFile")]),
    ("LearnPress 4.2.7", "http://127.0.0.1:10205/", CHECKS, ARGS,
     [("inject.sqli", "@c_only_fields"), ("inject.sqli", "@c_fields")]),
    ("Fixed plugins", "http://127.0.0.1:10204/", CHECKS, ARGS, []),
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
    if SERIAL:
        p.wait()  # timed probes: one site at a time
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
