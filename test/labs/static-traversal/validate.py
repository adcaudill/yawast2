#!/usr/bin/env python3
"""Validates the generic http.static-traversal against other labs' real
releases: it scans each target below whose lab is up (start the labs
first; those not up are skipped and listed) and checks the climb form
that read /etc/passwd, or that nothing did. Pass yawast's path as the
first argument, or have it on PATH."""
import json, os, shutil, ssl, subprocess, sys, tempfile, urllib.error, urllib.request

TARGETS = [  # lab, name, URL, the climb form expected (None: nothing)
    ("apache-traversal", "httpd 2.4.49 (CVE-2021-41773)", "http://127.0.0.1:8903/", "encoded-dots"),
    ("apache-traversal", "httpd 2.4.49 as shipped", "http://127.0.0.1:8905/", None),
    ("apache-traversal", "httpd 2.4.50 (CVE-2021-42013)", "http://127.0.0.1:8908/", "double-encoded-dots"),
    ("apache-traversal", "httpd 2.4.51", "http://127.0.0.1:8907/", None),
    ("aiohttp", "aiohttp 3.9.1 (CVE-2024-23334)", "http://127.0.0.1:9221/", "plain"),
    ("aiohttp", "aiohttp 3.9.2", "http://127.0.0.1:9222/", None),
    ("uwsgi", "uWSGI 2.0.16 (CVE-2018-7490)", "http://127.0.0.1:9751/", "encoded-slash"),
    ("uwsgi", "uWSGI 2.0.17", "http://127.0.0.1:9752/", None),
    ("node-traversal", "Node.js 8.5.0 (CVE-2017-14849)", "http://127.0.0.1:9341/", "detour"),
    ("node-traversal", "Node.js 8.6.0", "http://127.0.0.1:9342/", None),
    ("nexus", "Nexus 3.68.0 (CVE-2024-4956)", "http://127.0.0.1:9231/", "encoded-slashes-first"),
    ("nexus", "Nexus 3.69.0", "http://127.0.0.1:9232/", None),
    ("glassfish", "GlassFish 4.1 (CVE-2017-1000028)", "https://127.0.0.1:9351/", "overlong-utf8-dots"),
    ("glassfish", "GlassFish 5.1", "https://127.0.0.1:9352/", None),
    ("jetty", "Jetty 9.4.37 (CVE-2021-28164)", "http://127.0.0.1:9721/", "webinf-encoded-dot"),
    ("jetty", "Jetty 9.4.40 (CVE-2021-34429)", "http://127.0.0.1:9722/", "webinf-unicode-dot"),
    ("jetty", "Jetty 9.4.43", "http://127.0.0.1:9723/", None),
]

yawast = sys.argv[1] if len(sys.argv) > 1 else shutil.which("yawast")
if not yawast:
    raise SystemExit("yawast not found (pass its path)")


insecure = ssl._create_unverified_context()


def up(url):
    try:
        urllib.request.urlopen(url, timeout=10, context=insecure)
    except urllib.error.HTTPError:
        return True
    except OSError:
        return False
    return True


d = tempfile.mkdtemp()
procs, skipped = [], set()
for lab, name, url, want in TARGETS:
    if not up(url):
        skipped.add(lab)
        continue
    out = os.path.join(d, "".join(c if c.isalnum() else "_" for c in name) + ".json")
    args = [yawast, "scan", url, "--checks", "recon.root,discovery.crawl,http.static-traversal", "--format", "json", "--output", out]
    procs.append((name, want, subprocess.Popen(args, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL), out))
ok = bool(procs)
for name, want, p, out in procs:
    p.wait()
    got = [f["evidence"]["data"].get("technique") for f in json.load(open(out))["findings"] if f["rule_id"] == "http.static-traversal"]
    good = got == ([want] if want else [])
    ok = ok and good
    print(f"{name}: {got or 'nothing'}" + ("" if good else f"   <-- want {want or 'nothing'}"))
if skipped:
    print("not up (skipped):", ", ".join(sorted(skipped)))
shutil.rmtree(d)
raise SystemExit(0 if ok else 1)
