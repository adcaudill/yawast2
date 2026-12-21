#!/usr/bin/env python3
"""Scans the lab's application servers from their roots (at once) with the
generic inject.crlf and checks: Node.js 4.2.6 (CVE-2016-2216, characters
truncated to line breaks, in either order), Puma 4.3.1 (CVE-2020-5247, a bare CR, read from the
raw header block), Gunicorn 19.4.5 (CVE-2018-1000164, a CR LF) and
WEBrick on Ruby 2.4.3 (CVE-2017-17742) report a header of yawast's own,
their fixed releases nothing, except WEBrick on Ruby 2.4.4, whose fix
stops CR LF and not a bare LF. Pass yawast's path as
the first argument, or have it on PATH."""
import json, os, shutil, ssl, subprocess, sys, tempfile, time, urllib.error, urllib.request

WAIT = 300
WATCH = {"inject.crlf"}
CHECKS = "recon.root,discovery.crawl,inject.crlf"
TARGETS = [  # name, URL, checks, scan arguments, findings expected: (rule, text in the payload or @parameter)
    ("Node.js 4.2.6 (CVE-2016-2216)", "http://127.0.0.1:10441/", CHECKS, [], [("inject.crlf", "@next")]),
    ("Node.js 4.3.0", "http://127.0.0.1:10442/", CHECKS, [], []),
    ("Puma 4.3.1 (CVE-2020-5247)", "http://127.0.0.1:10443/", CHECKS, [], [("inject.crlf", "\rX-Yawast")]),
    ("Puma 4.3.3", "http://127.0.0.1:10444/", CHECKS, [], []),
    ("Gunicorn 19.4.5 (CVE-2018-1000164)", "http://127.0.0.1:10445/", CHECKS, [], [("inject.crlf", "\r\nX-Yawast")]),
    ("Gunicorn 19.5.0", "http://127.0.0.1:10446/", CHECKS, [], []),
    ("WEBrick, Ruby 2.4.3 (CVE-2017-17742)", "http://127.0.0.1:10447/", CHECKS, [], [("inject.crlf", "\r\nX-Yawast")]),
    # Ruby 2.4.4 refuses CR LF but writes a bare LF as given.
    ("WEBrick, Ruby 2.4.4", "http://127.0.0.1:10448/", CHECKS, [], [("inject.crlf", "\nX-Yawast")]),
    ("uvicorn 0.11.6 (CVE-2020-7695)", "http://127.0.0.1:10743/", CHECKS, [], [("inject.crlf", "\r\nX-Yawast")]),
    ("uvicorn 0.11.7", "http://127.0.0.1:10744/", CHECKS, [], []),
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
