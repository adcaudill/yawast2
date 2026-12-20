#!/usr/bin/env python3
"""Scans the lab's five upload pages (at once) with http.upload at
intrusive and checks http.upload.image-command, keyed by the CVE whose
image ran sleep: ImageMagick 6.9.2-10 CVE-2016-3714 and CVE-2019-6116 (its
Ghostscript is 9.26), Ghostscript 9.23 CVE-2018-16509, CVE-2018-19475 and
CVE-2019-6116, 9.25 CVE-2018-19475, 9.26 CVE-2019-6116, 9.56.1 nothing.
With --oob (the lab's interactsh-server), ImageMagick 6.9.2-10 also
reports http.upload.image-fetch (an MVG's url: fetched, CVE-2016-3718).
Pass yawast's path as the first argument, or have it on PATH."""
import json, os, shutil, ssl, subprocess, sys, tempfile, time, urllib.error, urllib.request

WAIT = 120
WATCH = {"http.upload.image-command", "http.upload.image-fetch"}
CHECKS = "recon.root,discovery.crawl,http.upload"
ARGS = ["--level", "intrusive", "--oob", "http://127.0.0.1:10878", "--oob-domain", "oast.example.com",
        "--oob-token", "lab-only-oob-token", "--oob-wait", "15s"]
TARGETS = [  # name, URL, checks, scan arguments, findings expected: (rule, text in the payload or @parameter)
    ("ImageMagick 6.9.2-10 (CVE-2016-3714)", "http://127.0.0.1:10870/", CHECKS, ARGS,
     [("http.upload.image-command", "graphic-context"), ("http.upload.image-command", ".actual_pdfpaintproc"),
      ("http.upload.image-fetch", "url(http://")]),
    ("Ghostscript 9.23", "http://127.0.0.1:10866/", CHECKS, ARGS,
     [("http.upload.image-command", "putdeviceprops"), ("http.upload.image-command", "300367"), ("http.upload.image-command", ".actual_pdfpaintproc")]),
    ("Ghostscript 9.25 (CVE-2018-19475)", "http://127.0.0.1:10867/", CHECKS, ARGS, [("http.upload.image-command", "300367")]),
    ("Ghostscript 9.26 (CVE-2019-6116)", "http://127.0.0.1:10868/", CHECKS, ARGS, [("http.upload.image-command", ".actual_pdfpaintproc")]),
    ("Ghostscript 9.56.1", "http://127.0.0.1:10869/", CHECKS, ARGS, []),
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
