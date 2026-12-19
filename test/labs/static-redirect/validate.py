#!/usr/bin/env python3
"""Scans the lab's servers from their roots (at once) with the generic
inject.redirect and checks: Tomcat 9.0.11 (CVE-2018-11784), serve-static
1.7.1 (CVE-2015-1164), aiohttp 3.7.3 (CVE-2021-21330), fastify-static
4.2.3 (CVE-2021-22963) and Python 3.10.5's http.server (CVE-2021-28861)
report an open redirect in the path, and Koa 2.16.1 (CVE-2025-8129) and
2.16.2 (CVE-2025-62595) one through the Referer of a redirect back; all
report an open redirect in the path, their fixed
releases nothing. Pass yawast's path as the first argument, or have it on
PATH."""
import json, os, shutil, ssl, subprocess, sys, tempfile, time, urllib.error, urllib.request

WAIT = 300
WATCH = {"inject.redirect.open"}
CHECKS = "recon.root,discovery.crawl,inject.redirect"
R = [("inject.redirect.open", "@path")]
TARGETS = [  # name, URL, checks, scan arguments, findings expected: (rule, text in the payload or @parameter)
    ("Tomcat 9.0.11 (CVE-2018-11784)", "http://127.0.0.1:10401/", CHECKS, [], [("inject.redirect.open", "/%2e%2e/")]),
    ("Tomcat 9.0.12", "http://127.0.0.1:10402/", CHECKS, [], []),
    ("serve-static 1.7.1 (CVE-2015-1164)", "http://127.0.0.1:10403/", CHECKS, [], R),
    ("serve-static 1.7.2", "http://127.0.0.1:10404/", CHECKS, [], []),
    ("aiohttp 3.7.3 (CVE-2021-21330)", "http://127.0.0.1:10405/", CHECKS, [], R),
    ("aiohttp 3.7.4", "http://127.0.0.1:10406/", CHECKS, [], []),
    ("fastify-static 4.2.3 (CVE-2021-22963)", "http://127.0.0.1:10407/", CHECKS, [], R),
    ("fastify-static 4.2.4", "http://127.0.0.1:10408/", CHECKS, [], []),
    ("Python 3.10.5 http.server (CVE-2021-28861)", "http://127.0.0.1:10409/", CHECKS, [], R),
    ("Python 3.10.6 http.server", "http://127.0.0.1:10410/", CHECKS, [], []),
    ("Koa 2.16.1 (CVE-2025-8129)", "http://127.0.0.1:10413/", CHECKS, [], [("inject.redirect.open", "Referer: https://")]),
    ("Koa 2.16.2 (CVE-2025-62595)", "http://127.0.0.1:10414/", CHECKS, [], [("inject.redirect.open", "Referer: //")]),
    ("Koa 2.16.3", "http://127.0.0.1:10415/", CHECKS, [], []),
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
